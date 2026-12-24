"""Repository releases keep content integrity distinct from provenance survival."""

from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from aegismark.benchmark.attacks import truncate_text
from aegismark.code import strip_invisible
from aegismark.code.repo_scanner import (
    EXCLUDED_DIRS,
    MANIFEST_NAME,
    embed_repository,
    verify_repository,
)

KEY = "repository-integration-test-key"
OWNER = "SEU-CyberSec"


@pytest.fixture()
def source_repo(tmp_path: Path) -> Path:
    root = tmp_path / "源代码"
    (root / "pkg").mkdir(parents=True)
    (root / "module.py").write_text(
        '# UTF-8 source\nLABEL = "东南大学"\n', encoding="utf-8"
    )
    (root / "pkg/catalog.py").write_text(
        "LABELS = [\n" + "\n".join(f"    'value-{i}'," for i in range(400)) + "\n]\n",
        encoding="utf-8",
    )
    (root / "pkg/noexecute.py").write_text(
        'raise RuntimeError("must never execute source")\n', encoding="utf-8"
    )
    (root / "README.md").write_text(
        "\n\n".join(
            f"## Section {i}\n"
            "Provenance records identify publishers and release assets. "
            "Document frames preserve visible UTF-8 text and survive truncation. "
            "File hashes independently record exact content integrity."
            for i in range(9)
        ),
        encoding="utf-8",
    )
    (root / "short.md").write_text("# Brief note\n", encoding="utf-8")
    (root / "asset.bin").write_bytes(bytes(range(256)))
    return root


def _manifest(root: Path) -> dict[str, Any]:
    return json.loads((root / MANIFEST_NAME).read_text(encoding="utf-8"))


def _rows(report: dict[str, Any]) -> dict[str, Any]:
    return {row["path"]: row for row in report["files"]}


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "aegismark", *args],
        text=True,
        encoding="utf-8",
        capture_output=True,
        check=False,
        timeout=60,
    )


def test_embed_manifest_hashes_ast_channels_and_originals(
    source_repo: Path,
    tmp_path: Path,
) -> None:
    original = {
        p.relative_to(source_repo): p.read_bytes()
        for p in source_repo.rglob("*")
        if p.is_file()
    }
    out = tmp_path / "release"
    manifest = embed_repository(source_repo, out, KEY, OWNER, "release-v0.2")
    assert manifest == _manifest(out)
    assert len(manifest["authentication"]["tag"]) == 64
    assert manifest["authentication"]["algorithm"] == "HMAC-SHA256"
    assert len(manifest["files"]) == 5
    for row in manifest["files"]:
        before, after = original[Path(row["path"])], (out / row["path"]).read_bytes()
        assert row["sha256_before"] == hashlib.sha256(before).hexdigest()
        assert row["sha256_after"] == hashlib.sha256(after).hexdigest()
        assert row["asset_name"] == "release-v0.2/" + row["path"]
        assert len(row["owner_id"]) == len(row["asset_id"]) == 8
        if row["modality"] == "python":
            assert row["ast_equivalent"]
            assert row["ast_sha256_before"] == row["ast_sha256_after"]
            assert ast.dump(ast.parse(before.decode("utf-8"))) == ast.dump(
                ast.parse(after.decode("utf-8"))
            )
            assert "comment-header" in row["channels_embedded"]
        elif row["path"] == "short.md":
            assert row["status"] == "skipped_short" and before == after
        else:
            assert strip_invisible(after.decode("utf-8")) == before.decode("utf-8")
    assert (out / "asset.bin").read_bytes() == bytes(range(256))
    assert all(
        (source_repo / name).read_bytes() == data for name, data in original.items()
    )
    report = verify_repository(out, KEY)
    assert report["manifest_authenticated"] and report["verification_passed"]
    assert report["total_files"] == 5 and report["verified_watermarks"] == 4
    assert report["skipped_files"] == report["unmarked_or_stripped"] == 1
    assert report["modified_but_provenance_intact"] == 0
    assert all(row["hash_matches"] for row in report["files"])


def test_comment_removal_reformat_and_markdown_truncation(
    source_repo: Path,
    tmp_path: Path,
) -> None:
    out = tmp_path / "release"
    embed_repository(source_repo, out, KEY, OWNER)
    module = out / "module.py"
    module.write_text(
        "\n".join(
            line + "  " for line in module.read_text(encoding="utf-8").splitlines()
        ),
        encoding="utf-8",
    )
    catalog = out / "pkg/catalog.py"
    catalog.write_text(
        "\n".join(
            line
            for line in catalog.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        ),
        encoding="utf-8",
    )
    document = out / "README.md"
    document.write_text(
        truncate_text(document.read_text(encoding="utf-8")), encoding="utf-8"
    )
    report = verify_repository(out, KEY)
    assert report["verification_passed"] and report["verified_watermarks"] == 4
    assert report["modified_but_provenance_intact"] == 3
    rows = _rows(report)
    assert rows["pkg/catalog.py"]["channel"] == "structural-quotes"
    assert rows["pkg/catalog.py"]["ast_matches_manifest"]
    assert rows["module.py"]["ast_matches_manifest"]
    for name in ("module.py", "pkg/catalog.py", "README.md"):
        assert rows[name]["hash_matches"] is False
        assert rows[name]["provenance_matches_manifest"]


def test_semantic_change_is_not_misreported_as_ast_equivalence(
    source_repo: Path,
    tmp_path: Path,
) -> None:
    out = tmp_path / "release"
    embed_repository(source_repo, out, KEY, OWNER)
    path = out / "module.py"
    path.write_text(path.read_text(encoding="utf-8") + "VALUE = 42\n", encoding="utf-8")
    row = _rows(verify_repository(out, KEY))["module.py"]
    assert row["verified"] and row["status"] == "modified_provenance_intact"
    assert row["ast_matches_manifest"] is False and row["hash_matches"] is False


def test_wrong_key_with_and_without_manifest(source_repo: Path, tmp_path: Path) -> None:
    out = tmp_path / "release"
    embed_repository(source_repo, out, KEY, OWNER)
    report = verify_repository(out, "wrong-key")
    assert report["manifest_authenticated"] is False
    assert report["manifest_error"] and report["verified_watermarks"] == 0
    assert not report["verification_passed"]
    (out / MANIFEST_NAME).unlink()
    report = verify_repository(out, "wrong-key")
    assert report["manifest_authenticated"] is None
    assert report["verified_watermarks"] == 0
    assert report["unmarked_or_stripped"] == report["total_files"]


def test_optional_manifest_and_explicit_custom_path(
    source_repo: Path, tmp_path: Path
) -> None:
    out, manifest = tmp_path / "release", tmp_path / "authenticated-index.json"
    embed_repository(source_repo, out, KEY, OWNER, manifest_path=manifest)
    assert manifest.exists() and not (out / MANIFEST_NAME).exists()
    report = verify_repository(out, KEY, manifest)
    assert report["manifest_authenticated"] and report["verification_passed"]
    report = verify_repository(out, KEY)
    assert (
        report["manifest_authenticated"] is None and report["verified_watermarks"] == 4
    )
    assert not report[
        "verification_passed"
    ]  # The short unmarked file has no trusted skip record.


def test_missing_stripped_and_new_files_fail_verification(
    source_repo: Path, tmp_path: Path
) -> None:
    out = tmp_path / "release"
    embed_repository(source_repo, out, KEY, OWNER)
    (out / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    (out / "pkg/noexecute.py").unlink()
    (out / "new.py").write_text("VALUE = 2\n", encoding="utf-8")
    report = verify_repository(out, KEY)
    rows = _rows(report)
    assert not report["verification_passed"] and report["missing_files"] == 1
    assert report["total_files"] == 6 and report["verified_watermarks"] == 2
    assert rows["pkg/noexecute.py"]["status"] == "missing"
    assert (
        rows["module.py"]["status"]
        == rows["new.py"]["status"]
        == "unmarked_or_stripped"
    )
    assert rows["new.py"]["hash_matches"] is None


def test_manifest_binds_provenance_to_expected_asset(
    source_repo: Path, tmp_path: Path
) -> None:
    out = tmp_path / "release"
    embed_repository(source_repo, out, KEY, OWNER)
    (out / "module.py").write_bytes((out / "pkg/catalog.py").read_bytes())
    report = verify_repository(out, KEY)
    row = _rows(report)["module.py"]
    assert row["authenticated"] and row["detected"]
    assert row["provenance_matches_manifest"] is False and not row["verified"]
    assert row["status"] == "provenance_mismatch" and not report["verification_passed"]


@pytest.mark.parametrize("field,value", [("owner", "changed"), ("schema_version", 2)])
def test_modified_manifest_is_not_trusted(
    source_repo: Path, tmp_path: Path, field: str, value: object
) -> None:
    out = tmp_path / "release"
    embed_repository(source_repo, out, KEY, OWNER)
    manifest = _manifest(out)
    manifest[field] = value
    (out / MANIFEST_NAME).write_text(json.dumps(manifest), encoding="utf-8")
    report = verify_repository(out, KEY)
    assert (
        report["manifest_authenticated"] is False and not report["verification_passed"]
    )
    assert report["verified_watermarks"] == 4
    assert all(row["hash_matches"] is None for row in report["files"])


def test_malformed_authentication_is_reported_without_traceback(
    source_repo: Path, tmp_path: Path
) -> None:
    out = tmp_path / "release"
    embed_repository(source_repo, out, KEY, OWNER)
    manifest = _manifest(out)
    manifest["authentication"]["tag"] = "无效标签"
    (out / MANIFEST_NAME).write_text(
        json.dumps(manifest, ensure_ascii=False), encoding="utf-8"
    )
    report = verify_repository(out, KEY)
    assert report["manifest_authenticated"] is False
    assert report["manifest_error"]


@pytest.mark.parametrize("directory", sorted(EXCLUDED_DIRS))
def test_default_exclusions(source_repo: Path, tmp_path: Path, directory: str) -> None:
    excluded = source_repo / directory / "nested"
    excluded.mkdir(parents=True)
    (excluded / "broken.py").write_text("def invalid(:", encoding="utf-8")
    out = tmp_path / "release"
    manifest = embed_repository(source_repo, out, KEY, OWNER)
    assert len(manifest["files"]) == 5 and not (out / directory).exists()
    assert verify_repository(out, KEY)["total_files"] == 5


def test_user_exclude_globs(source_repo: Path, tmp_path: Path) -> None:
    out = tmp_path / "release"
    manifest = embed_repository(
        source_repo, out, KEY, OWNER, exclude=["pkg/**", "short.md", "*.bin"]
    )
    assert {row["path"] for row in manifest["files"]} == {"module.py", "README.md"}
    assert not (out / "pkg").exists() and not (out / "asset.bin").exists()
    assert verify_repository(out, KEY)["verification_passed"]
    assert verify_repository(out, KEY, exclude=["*.md"])["total_files"] == 1


@pytest.mark.parametrize("overlap", ["same", "child", "parent"])
def test_overlapping_directories_are_rejected(source_repo: Path, overlap: str) -> None:
    out = {
        "same": source_repo,
        "child": source_repo / "out",
        "parent": source_repo.parent,
    }[overlap]
    with pytest.raises(ValueError, match="disjoint"):
        embed_repository(source_repo, out, KEY, OWNER)


def test_output_is_not_overwritten_and_invalid_source_is_preflighted(
    source_repo: Path, tmp_path: Path
) -> None:
    out = tmp_path / "release"
    out.mkdir()
    sentinel = out / "keep.txt"
    sentinel.write_text("retain", encoding="utf-8")
    with pytest.raises(ValueError, match="absent or empty"):
        embed_repository(source_repo, out, KEY, OWNER)
    assert sentinel.read_text(encoding="utf-8") == "retain"
    new_output = tmp_path / "invalid-output"
    (source_repo / "zz_invalid.py").write_text("def broken(:", encoding="utf-8")
    with pytest.raises(SyntaxError):
        embed_repository(source_repo, new_output, KEY, OWNER)
    assert not new_output.exists()


def test_non_utf8_file_is_rejected_before_output(
    source_repo: Path, tmp_path: Path
) -> None:
    (source_repo / "invalid.md").write_bytes(b"\xff\xfe")
    out = tmp_path / "release"
    with pytest.raises(UnicodeError):
        embed_repository(source_repo, out, KEY, OWNER)
    assert not out.exists()


def test_repo_cli_with_key_file_and_wrong_key(
    source_repo: Path, tmp_path: Path
) -> None:
    out, key_file = tmp_path / "发布", tmp_path / "secret.txt"
    key_file.write_text(KEY + "\n", encoding="utf-8")
    result = _cli(
        "repo-embed",
        "--input-dir",
        str(source_repo),
        "--output-dir",
        str(out),
        "--secret-file",
        str(key_file),
        "--owner",
        OWNER,
        "--asset-prefix",
        "release-v0.2",
        "--exclude",
        "short.md",
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["embedded_files"] == 4
    result = _cli(
        "repo-verify", "--input-dir", str(out), "--secret-file", str(key_file)
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["verified_watermarks"] == 4
    result = _cli("repo-verify", "--input-dir", str(out), "--secret", "wrong")
    assert (
        result.returncode == 1 and json.loads(result.stdout)["verified_watermarks"] == 0
    )
    result = _cli(
        "repo-embed",
        "--input-dir",
        str(source_repo),
        "--output-dir",
        str(source_repo / "nested"),
        "--secret",
        KEY,
        "--owner",
        OWNER,
    )
    assert result.returncode == 2 and "disjoint" in json.loads(result.stderr)["error"]
