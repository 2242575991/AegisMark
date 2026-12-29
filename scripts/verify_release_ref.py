"""Refuse to publish assets unless tag, source and build metadata all agree."""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
from pathlib import Path


def verify_release_ref(root: Path, ref: str, *, publish: bool = True) -> dict[str, str]:
    # Only the project's literal version is needed; this also runs on Python 3.10.
    raw = (root / "pyproject.toml").read_text(encoding="utf-8")
    section = raw.split("[project]\n", 1)[1].split("\n[", 1)[0]
    match = re.search(
        r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"\s*$', section, re.MULTILINE
    )
    if match is None:
        raise ValueError("pyproject.toml requires a literal release version")
    project = match[1]
    module = ast.parse((root / "aegismark/__init__.py").read_text(encoding="utf-8"))
    versions = [
        ast.literal_eval(node.value)
        for node in module.body
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "__version__" for t in node.targets)
    ]
    if len(versions) != 1 or project != versions[0]:
        raise ValueError("package __version__ and pyproject.toml version disagree")
    if publish:
        if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", ref) or ref != "v" + project:
            raise ValueError("release tag must match __version__ and pyproject.toml")

        def commit(revision: str) -> str:
            return subprocess.check_output(
                ["git", "rev-parse", "--verify", revision], cwd=root, text=True
            ).strip()

        if commit("HEAD^{commit}") != commit("refs/tags/" + ref + "^{commit}"):
            raise ValueError("checked-out commit does not match the target release tag")
    return {"release_ref": ref, "version": project}


def main() -> None:
    print(
        json.dumps(
            verify_release_ref(
                Path(__file__).resolve().parents[1],
                os.environ["RELEASE_REF"],
                publish=os.environ.get("RELEASE_PUBLISH", "true") == "true",
            ),
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
