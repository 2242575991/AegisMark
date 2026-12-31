"""Validate reusable integration contracts and reviewable collaboration drafts."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from aegismark import __version__
from scripts import seed_github_issues as seeder

ROOT = Path(__file__).resolve().parents[1]


def test_action_and_precommit_metadata() -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    assert action["name"] == "AegisMark Provenance Verify"
    assert action["runs"]["using"] == "composite"
    assert {"input-dir", "public-key", "secret", "manifest"} <= action["inputs"].keys()
    assert "verification-passed" in action["outputs"]
    steps = action["runs"]["steps"]
    assert steps[0]["uses"].startswith("actions/setup-python@")
    assert "github.action_path" in steps[1]["env"]["AEGISMARK_ACTION_PATH"]
    for step in steps:
        if "run" in step:
            assert step["shell"] == "bash"
            assert "${{" not in step["run"]
    hooks = yaml.safe_load(
        (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    )
    assert len(hooks) == 3
    hook = next(h for h in hooks if h["id"] == "aegismark-repo-verify")
    assert hook["id"] == "aegismark-repo-verify" and hook["language"] == "python"
    assert hook["entry"] == "aegismark repo-verify --input-dir ."
    assert hook["pass_filenames"] is False and hook["always_run"] is True
    assert {"pre-commit", "pre-push", "manual"} == set(hook["stages"])


@pytest.mark.parametrize("returncode", [0, 1, 2])
def test_action_runs_cli_with_safe_argument_passing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    returncode: int,
) -> None:
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    run = next(s for s in action["runs"]["steps"] if s.get("id") == "verify")["run"]
    script = run.split("python - <<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    output = tmp_path / "github-output"
    values = {
        "AEGISMARK_INPUT_DIR": "release with spaces",
        "AEGISMARK_PUBLIC_KEY": "keys/trusted public.pem",
        "AEGISMARK_MANIFEST": "custom.json",
        "AEGISMARK_SECRET_FILE": "",
        "AEGISMARK_SECRET": "never-put-on-command-line",
        "AEGISMARK_EXCLUDE": "docs/drafts/**\n*.tmp",
        "GITHUB_OUTPUT": str(output),
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    seen = []

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert kwargs.get("shell", False) is False
        assert values["AEGISMARK_SECRET"] not in args
        seen.append(args)
        return subprocess.CompletedProcess(
            args, returncode, '{"verification_passed":true}\n', ""
        )

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(SystemExit) as exit_info:
        exec(compile(script, "action.yml:verify", "exec"), {})
    assert exit_info.value.code == returncode
    assert seen == [
        [
            sys.executable,
            "-m",
            "aegismark",
            "repo-verify",
            "--input-dir",
            "release with spaces",
            "--manifest",
            "custom.json",
            "--public-key",
            "keys/trusted public.pem",
            "--exclude",
            "docs/drafts/**",
            "--exclude",
            "*.tmp",
        ]
    ]
    assert output.read_text(encoding="utf-8") == (
        "verified=" + str(returncode == 0).lower() + "\n"
    )


def test_citation_release_and_authors() -> None:
    citation = yaml.safe_load((ROOT / "CITATION.cff").read_text(encoding="utf-8"))
    assert citation["version"] == __version__ == "1.11.0"
    assert citation["repository-code"] == "https://github.com/2242575991/AegisMark"
    assert citation["url"] == "https://2242575991.github.io/AegisMark/"
    assert citation["authors"][0]["family-names"] == "Liang"
    authors = (ROOT / "AUTHORS.md").read_text(encoding="utf-8")
    assert "coding-agent assistance" not in authors
    assert "梁子恒" in authors and "陈立全 教授" in authors


def test_release_and_pages_workflows_are_valid_and_self_verifying() -> None:
    release_wf = yaml.safe_load(
        (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    )
    triggers = release_wf.get("on") or release_wf.get(True)
    assert triggers["push"]["tags"] == ["v*"]
    assert "workflow_dispatch" in triggers
    assert release_wf["permissions"] == {"contents": "write"}
    steps = release_wf["jobs"]["release"]["steps"]
    joined_runs = "\n".join(step.get("run", "") for step in steps)
    assert "build_sdist" in joined_runs and "build_wheel" in joined_runs
    assert "dist/visual_audit_dashboard.html" in joined_runs
    assert "RELEASE_PROVENANCE_RECEIPT.json" in joined_runs
    assert "SHA256SUMS.txt" in joined_runs
    assert "receipt-verify" in joined_runs
    assert "gh release create" in joined_runs

    pages_wf = yaml.safe_load(
        (ROOT / ".github/workflows/pages.yml").read_text(encoding="utf-8")
    )
    pages_triggers = pages_wf.get("on") or pages_wf.get(True)
    assert "workflow_dispatch" in pages_triggers
    assert "push" not in pages_triggers
    pages_runs = "\n".join(
        step.get("run", "") for step in pages_wf["jobs"]["build-site"]["steps"]
    )
    assert "scripts/build_pages_site.py" in pages_runs


@pytest.mark.parametrize("extra", [[], ["--dry-run"]])
def test_seeder_dry_run_works_without_gh_or_network(
    tmp_path: Path, extra: list[str]
) -> None:
    environment = os.environ.copy()
    environment["PATH"] = ""
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/seed_github_issues.py"),
            "--repo",
            "example/aegismark",
            *extra,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=30,
        cwd=tmp_path,
        env=environment,
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["mode"] == "dry-run" and data["created"] == 0
    assert data["task_count"] == len(data["issues"]) == 15
    assert [issue["number"] for issue in data["issues"]] == list(range(1, 16))
    assert {
        label
        for issue in data["issues"]
        for label in issue["labels"]
        if label.startswith("workstream:")
    } == {"workstream:A", "workstream:B", "workstream:C"}
    for issue in data["issues"]:
        assert "help wanted" in issue["labels"]
        assert "Acceptance / 验收标准" in issue["body"]
        assert "Unclaimed." in issue["body"]
    assert not list(tmp_path.iterdir())


def test_seeder_apply_uses_utf8_body_files_and_skips_existing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tasks = seeder.parse_playbook()
    monkeypatch.setattr(seeder.shutil, "which", lambda name: "gh")
    monkeypatch.setattr(
        seeder,
        "_pages",
        lambda endpoint: (
            [
                {
                    "body": tasks[0].marker,
                    "html_url": "https://github.com/example/repo/issues/1",
                }
            ]
            if "/issues?" in endpoint
            else [{"name": "help wanted"}]
        ),
    )
    calls: list[list[str]] = []

    def fake_gh(args: list[str]) -> str:
        calls.append(args)
        if args[:2] == ["issue", "create"]:
            file = Path(args[args.index("--body-file") + 1])
            body = file.read_text(encoding="utf-8")
            assert "验收标准" in body and "aegismark-collaboration:" in body
            assert "--body" not in args
            return "https://github.com/example/repo/issues/2"
        return ""

    monkeypatch.setattr(seeder, "_gh", fake_gh)
    result = seeder.apply_issues("example/repo", tasks)
    assert len(result["created"]) == 14 and result["skipped_existing"] == 1
    assert not any(args[:3] == ["label", "create", "help wanted"] for args in calls)
    assert sum(args[:2] == ["issue", "create"] for args in calls) == 14
    monkeypatch.setattr(
        seeder,
        "_pages",
        lambda endpoint: [
            {
                "body": task.marker,
                "html_url": f"https://github.com/example/repo/issues/{task.number}",
            }
            for task in tasks
        ],
    )
    calls.clear()
    assert seeder.apply_issues("example/repo", tasks)["skipped_existing"] == 15
    assert calls == []


def test_seeder_incomplete_playbook_and_missing_gh(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "incomplete.md"
    text = seeder.PLAYBOOK.read_text(encoding="utf-8")
    path.write_text(
        "\n".join(line for line in text.splitlines() if not line.startswith("| 15 |")),
        encoding="utf-8",
        newline="\n",
    )
    with pytest.raises(ValueError, match="exactly 15 unique"):
        seeder.parse_playbook(path)
    monkeypatch.setattr(seeder.shutil, "which", lambda name: None)
    assert seeder.main(["--repo", "example/repo", "--apply"]) == 2
    assert "requires" in json.loads(capsys.readouterr().err)["error"]
    with pytest.raises(SystemExit):
        seeder.main(["--repo", "invalid"])
