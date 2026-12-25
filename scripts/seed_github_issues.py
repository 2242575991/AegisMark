"""Turn the collaboration playbook into 15 reviewable GitHub issue drafts.

Default mode only prints JSON and does not require gh or network access.
Explicit --apply creates missing labels/issues through gh, using stable markers
for idempotency and UTF-8 body files instead of shell interpolation.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

PLAYBOOK = Path(__file__).resolve().parents[1] / "docs/COLLABORATION_PLAYBOOK.md"


@dataclass(frozen=True)
class IssueTask:
    """One actual playbook row with its claim instructions and acceptance criteria."""

    number: int
    title: str
    body: str
    labels: tuple[str, ...]

    @property
    def marker(self) -> str:
        return f"<!-- aegismark-collaboration:{self.number:02d} -->"


def parse_playbook(path: Path = PLAYBOOK) -> list[IssueTask]:
    """Parse all numbered task rows, requiring exactly the unique IDs 01..15."""
    tasks = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not re.match(r"^\|\s*\d{2}\s*\|", line):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != 5:
            raise ValueError("each collaboration task must contain five table cells")
        identifier, month, scope, acceptance, review = cells
        number = int(identifier)
        tags = re.findall(r"`([^`]+)`", month)
        stream = review.split("/", 1)[0].strip()
        if len(tags) != 1 or stream not in {"A", "B", "C"}:
            raise ValueError(f"task {identifier} has invalid labels/workstream")
        marker = f"<!-- aegismark-collaboration:{identifier} -->"
        body = (
            marker
            + "\n\n## Scope / 任务范围\n\n"
            + scope
            + "\n\n## Acceptance / 验收标准\n\n"
            + acceptance
            + "\n\n## Schedule and review / 时间与复核\n\n"
            + month
            + " · "
            + review
            + "\n\n## Claim / 认领\n\n"
            "Unclaimed. Comment with your proposed scope, availability and validation "
            "plan before implementation. A/B/C are suggested workstreams, not assigned "
            "people. Another workstream should review the resulting PR.\n\n"
            "尚未认领。请留言说明实现范围、时间和验收方式，由另一条工作线复核。"
            "不预填贡献者或完成记录。\n\n"
            f"Source: docs/COLLABORATION_PLAYBOOK.md · Task {identifier}.\n"
        )
        title = f"[Collaboration {identifier}] {scope.split('；', 1)[0]}"
        tasks.append(
            IssueTask(
                number,
                title[:240],
                body,
                (
                    "collaboration",
                    "help wanted",
                    f"area:{tags[0]}",
                    f"workstream:{stream}",
                ),
            )
        )
    if sorted(task.number for task in tasks) != list(range(1, 16)):
        raise ValueError(
            "playbook must contain exactly 15 unique tasks numbered 01..15"
        )
    return sorted(tasks, key=lambda task: task.number)


def _gh(args: list[str]) -> str:
    result = subprocess.run(
        ["gh", *args],
        text=True,
        encoding="utf-8",
        capture_output=True,
        check=False,
        timeout=60,
    )
    if result.returncode:
        raise RuntimeError("gh failed: " + result.stderr.strip())
    return result.stdout.strip()


def _pages(endpoint: str) -> list[dict[str, Any]]:
    pages = json.loads(_gh(["api", "--paginate", "--slurp", endpoint]))
    if not isinstance(pages, list) or any(not isinstance(page, list) for page in pages):
        raise ValueError("gh returned invalid paginated JSON")
    rows = [row for page in pages for row in page]
    if any(not isinstance(row, dict) for row in rows):
        raise ValueError("gh returned invalid API records")
    return rows


def apply_issues(repo: str, tasks: list[IssueTask]) -> dict[str, Any]:
    """Explicit opt-in mutation; reuse closed/open issues and existing labels."""
    if shutil.which("gh") is None:
        raise RuntimeError("--apply requires the authenticated GitHub CLI (gh)")
    issues = _pages(f"repos/{repo}/issues?state=all&per_page=100")
    existing: dict[int, str] = {}
    for issue in issues:
        if "pull_request" in issue:
            continue
        for match in re.finditer(
            r"<!-- aegismark-collaboration:(\d{2}) -->", issue.get("body") or ""
        ):
            existing[int(match.group(1))] = issue["html_url"]
    pending = [task for task in tasks if task.number not in existing]
    created = []
    if pending:
        labels = {row["name"] for row in _pages(f"repos/{repo}/labels?per_page=100")}
        required = {label for task in pending for label in task.labels}
        for label in sorted(required - labels):
            _gh(
                [
                    "label",
                    "create",
                    label,
                    "--repo",
                    repo,
                    "--color",
                    "087E68",
                    "--description",
                    "AegisMark collaboration playbook",
                ]
            )
        with TemporaryDirectory(prefix="aegismark-issue-drafts-") as temporary:
            for task in pending:
                body_file = Path(temporary) / f"task-{task.number:02d}.md"
                body_file.write_text(task.body, encoding="utf-8", newline="\n")
                args = [
                    "issue",
                    "create",
                    "--repo",
                    repo,
                    "--title",
                    task.title,
                    "--body-file",
                    str(body_file),
                ]
                for label in task.labels:
                    args.extend(["--label", label])
                url = _gh(args)
                created.append({"task": task.number, "url": url})
    return {
        "mode": "apply",
        "repo": repo,
        "task_count": len(tasks),
        "created": created,
        "skipped_existing": len(existing.keys() & {t.number for t in tasks}),
    }


def _repo(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+", value):
        raise argparse.ArgumentTypeError("repo must be owner/repository")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=_repo, required=True)
    parser.add_argument("--playbook", type=Path, default=PLAYBOOK)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--apply", action="store_true", help="create missing GitHub issues"
    )
    mode.add_argument(
        "--dry-run", action="store_true", help="print drafts (the default)"
    )
    args = parser.parse_args(argv)
    try:
        tasks = parse_playbook(args.playbook)
        report = (
            apply_issues(args.repo, tasks)
            if args.apply
            else {
                "mode": "dry-run",
                "repo": args.repo,
                "task_count": len(tasks),
                "created": 0,
                "issues": [asdict(task) for task in tasks],
            }
        )
        # ASCII JSON is portable even under legacy Windows terminal encodings.
        print(json.dumps(report, ensure_ascii=True, indent=2))
        return 0
    except (ValueError, OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
