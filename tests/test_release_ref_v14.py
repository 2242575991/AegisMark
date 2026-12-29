"""A dispatched release cannot build a different ref or relabel a version."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
import yaml

from aegismark import __version__
from scripts.verify_release_ref import verify_release_ref

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "tag",
    [
        "main",
        "v1.3.0",
        "v1.4.0",
        "1.4.0",
        "v1.4",
        "v1.4.0-rc1",
        "v1.4.1",
        "v1.4.0/evil",
        "--help",
        "",
    ],
)
def test_release_tag_mismatch_rejected_before_git_lookup(tag, monkeypatch):
    monkeypatch.setattr(
        subprocess,
        "check_output",
        lambda *a, **k: pytest.fail("invalid tag reached git"),
    )
    with pytest.raises(ValueError, match="tag must match"):
        verify_release_ref(ROOT, tag)


@pytest.mark.parametrize("same_commit", [True, False])
def test_release_checked_out_commit_must_equal_tag(monkeypatch, same_commit):
    calls = []

    def commit(args, **kwargs):
        calls.append(args)
        assert kwargs["cwd"] == ROOT
        return "a" * 40 if same_commit or args[-1] == "HEAD^{commit}" else "b" * 40

    monkeypatch.setattr(subprocess, "check_output", commit)
    if same_commit:
        assert verify_release_ref(ROOT, "v" + __version__)["version"] == __version__
    else:
        with pytest.raises(ValueError, match="checked-out commit"):
            verify_release_ref(ROOT, "v" + __version__)
    assert calls[-1][-1] == "refs/tags/v" + __version__ + "^{commit}"


def test_build_only_dispatch_validates_versions_without_publishing(monkeypatch):
    monkeypatch.setattr(
        subprocess,
        "check_output",
        lambda *a, **k: pytest.fail("build-only requires no tag"),
    )
    assert verify_release_ref(ROOT, "main", publish=False)["version"] == __version__


def test_release_rejects_disagreeing_source_versions(tmp_path):
    (tmp_path / "aegismark").mkdir()
    (tmp_path / "aegismark/__init__.py").write_text(
        '__version__ = "1.3.0"\n', encoding="utf-8"
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nversion = "1.4.0"\n', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="version disagree"):
        verify_release_ref(tmp_path, "v1.4.0")


def test_workflows_bind_dispatch_ref_and_smoke_before_release_assets():
    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["release"]
    steps = job["steps"]
    assert (
        steps[0]["with"]["ref"]
        == job["env"]["RELEASE_REF"]
        == "${{ inputs.tag || github.ref_name }}"
    )
    verify = next(
        i for i, s in enumerate(steps) if "verify_release_ref.py" in s.get("run", "")
    )
    build = next(i for i, s in enumerate(steps) if "build_sdist" in s.get("run", ""))
    smoke = next(
        i
        for i, s in enumerate(steps)
        if "python -I scripts/smoke_wheel.py" in s.get("run", "")
    )
    checksums = next(
        i for i, s in enumerate(steps) if "SHA256SUMS.txt" in s.get("run", "")
    )
    upload = next(
        i
        for i, s in enumerate(steps)
        if "actions/upload-artifact@" in s.get("uses", "")
    )
    assert verify < build < smoke < checksums < upload
    assert "setuptools>=77" in "\n".join(s.get("run", "") for s in steps)
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    quality = ci["jobs"]["quality"]["steps"]
    wheel = next(i for i, s in enumerate(quality) if "pip wheel" in s.get("run", ""))
    assert quality[wheel + 1]["run"] == "python -I scripts/smoke_wheel.py"
