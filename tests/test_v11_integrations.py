"""Execute the shipped Action, hook commands and offline browser proof engine."""

from __future__ import annotations

import copy
import hashlib
import json
import shlex
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import yaml

from aegismark import __version__
from aegismark.cli import main
from aegismark.pdf import embed_pdf, make_minimal_pdf
from aegismark.trust import (
    create_consistency_export,
    create_inclusion_export,
    parse_log_bytes,
)
from aegismark.web.trust import verify_trust_request
from scripts.build_pages_site import build_pages_site

ROOT = Path(__file__).resolve().parents[1]


def action():
    return yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))


def test_action_additive_inputs_outputs_and_uploads_survive_failures():
    data = action()
    assert {
        "audit-dir",
        "trust-store",
        "workers",
        "fail-on-unsigned",
        "upload-sarif",
        "upload-artifacts",
    } <= data["inputs"].keys()
    assert {
        "verification-passed",
        "audit-exit-code",
        "sarif-path",
        "junit-path",
        "markdown-path",
    } <= data["outputs"].keys()
    steps = data["runs"]["steps"]
    assert (
        next(s for s in steps if s.get("id") == "verify")["if"]
        == "${{ inputs.audit-dir == '' }}"
    )
    assert (
        next(s for s in steps if s.get("id") == "audit")["if"]
        == "${{ inputs.audit-dir != '' }}"
    )
    uploads = [s for s in steps if "upload-" in s.get("uses", "")]
    assert len(uploads) == 2
    assert all("always()" in s["if"] for s in uploads)
    assert any(s["uses"] == "github/codeql-action/upload-sarif@v4" for s in uploads)
    for step in steps:
        if "run" in step:
            assert step["shell"] == "bash" and "${{" not in step["run"]


@pytest.mark.parametrize(
    "state,code", [("verified", 0), ("unsigned", 1), ("input-error", 2)]
)
def test_action_executes_actual_cli_and_renders_one_snapshot(
    tmp_path, monkeypatch, state, code
):
    assets = tmp_path / "assets with spaces"
    assets.mkdir()
    (assets / "artifact.pdf").write_bytes(
        embed_pdf(make_minimal_pdf(), "action-test-key", "Publisher", timestamp=0)
        if state == "verified"
        else make_minimal_pdf()
    )
    output, summary = tmp_path / "github-output", tmp_path / "github-summary"
    env = {
        "AEGISMARK_AUDIT_DIR": str(
            assets if state != "input-error" else tmp_path / "missing"
        ),
        "AEGISMARK_WORKERS": "1",
        "AEGISMARK_SECRET": "action-test-key",
        "AEGISMARK_FAIL_TAMPERED": "true",
        "AEGISMARK_FAIL_UNSIGNED": "true",
        "AEGISMARK_FAIL_UNVERIFIED": "true",
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(output),
        "GITHUB_STEP_SUMMARY": str(summary),
        "AEGISMARK_TRUST_STORE": "",
        "AEGISMARK_PUBLIC_KEY": "",
        "AEGISMARK_SECRET_FILE": "",
        "AEGISMARK_EXCLUDE": "*.tmp\n",
    }
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    run = next(s for s in action()["runs"]["steps"] if s.get("id") == "audit")["run"]
    script = run.split("python - <<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    with pytest.raises(SystemExit) as exit_info:
        exec(compile(script, "action.yml:audit", "exec"), {})
    assert exit_info.value.code == code
    outputs = dict(
        line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines()
    )
    assert (
        outputs["exit-code"] == str(code)
        and outputs["verified"] == str(code == 0).lower()
    )
    if code == 2:
        assert "junit-path" not in outputs and not summary.exists()
    else:
        xml = ET.fromstring(Path(outputs["junit-path"]).read_bytes())
        assert xml.get("tests") == "1" and xml.get("failures") == str(code)
        assert (
            json.loads(Path(outputs["sarif-path"]).read_bytes())["version"] == "2.1.0"
        )
        assert Path(outputs["markdown-path"]).read_text(
            encoding="utf-8"
        ) == summary.read_text(encoding="utf-8")
        raw = json.loads((Path(outputs["report-dir"]) / "audit.json").read_bytes())
        assert raw["summary"]["total_files"] == 1


@pytest.mark.parametrize("hook_id", ["aegismark-audit-dir", "aegismark-doctor"])
def test_new_hooks_execute_exact_metadata_command_shape(
    tmp_path, monkeypatch, capsys, hook_id
):
    hooks = yaml.safe_load(
        (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    )
    hook = next(h for h in hooks if h["id"] == hook_id)
    assert hook["language"] == "python" and hook["pass_filenames"] is False
    assert hook["always_run"] and hook["require_serial"]
    assert hook["stages"] == ["pre-commit", "pre-push", "manual"]
    args = shlex.split(hook["entry"])[1:] + hook.get("args", [])
    monkeypatch.chdir(tmp_path)
    assert main(args) == 0
    assert (
        json.loads(capsys.readouterr().out)["summary"]["compliant"]
        if hook_id.endswith("audit-dir")
        else True
    )
    if hook_id.endswith("audit-dir"):
        (tmp_path / "unsigned.pdf").write_bytes(make_minimal_pdf())
        assert main(args) == 1


def test_browser_verifies_python_exports_without_server_or_network(tmp_path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is optional for the cross-language browser check")
    vectors = []
    for size in (0, 1, 2, 3, 7, 8, 9, 33, 65):
        entries = [hashlib.sha256(str(i).encode()).hexdigest() for i in range(size)]
        for old in sorted({0, size // 2, size}):
            proof = create_consistency_export(entries, old)
            vectors.append(
                {
                    "name": f"consistency-{old}-{size}",
                    "kind": "consistency",
                    "proof": proof,
                    "valid": True,
                }
            )
            if proof["proof"]:
                changed = copy.deepcopy(proof)
                changed["proof"][0] = "f" * 64
                vectors.append(
                    {
                        "name": f"changed-{old}-{size}",
                        "kind": "consistency",
                        "proof": changed,
                        "valid": False,
                    }
                )
        if size:
            vectors.append(
                {
                    "name": f"inclusion-{size}",
                    "kind": "inclusion",
                    "proof": create_inclusion_export(entries, size - 1),
                    "valid": True,
                }
            )
    demo = verify_trust_request({"demo": True})["demo_inputs"]
    proof = create_inclusion_export(parse_log_bytes(demo["log_jsonl"].encode()), 0)
    base = {
        "name": "signed-checkpoint",
        "kind": "inclusion",
        "proof": proof,
        "checkpoint": demo["checkpoint"],
        "keyring": demo["keyring"],
        "valid": True,
        "authenticated": True,
    }
    vectors.append(base)
    changed = copy.deepcopy(base)
    changed.update(
        name="changed-checkpoint-signature", valid=False, authenticated=False
    )
    changed["checkpoint"]["signature_b64"] = "A" * 86 + "=="
    vectors.append(changed)
    changed = copy.deepcopy(base)
    changed.update(name="revoked-key", valid=False, authenticated=False)
    changed["keyring"]["keys"][0]["status"] = "revoked"
    vectors.append(changed)
    changed = copy.deepcopy(base)
    changed.update(name="checkpoint-size", valid=False, authenticated=False)
    changed["checkpoint"]["tree_size"] += 1
    vectors.append(changed)
    result = subprocess.run(
        [node, str(ROOT / "scripts/check_merkle_ui.cjs")],
        input=json.dumps(vectors),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    evidence = json.loads(result.stdout)
    assert evidence["vectors"] == len(vectors) and evidence["offline"]


def test_static_bundle_ships_inspector_guide_and_hashed_assets(tmp_path):
    build_pages_site(tmp_path)
    manifest = json.loads((tmp_path / "site_manifest.json").read_bytes())
    for name in ("studio.html", "ci-cd-integration.md"):
        raw = (tmp_path / name).read_bytes()
        assert manifest["files"][name]["sha256"] == hashlib.sha256(raw).hexdigest()
    studio = (tmp_path / "studio.html").read_text(encoding="utf-8")
    assert "__VERSION__" not in studio and f"v{__version__}" in studio
    assert "inspectMerkleProof" in studio and "trust-offline-verify" in studio
    assert "<script src=" not in studio and "https://cdn" not in studio
    index = (tmp_path / "index.html").read_text(encoding="utf-8")
    for snippet in (
        f"@v{__version__}",
        "--format junit",
        "--format markdown",
        "prove-consistency",
        "aegismark-doctor",
    ):
        assert snippet in index
    guide = (ROOT / "docs/ci-cd-integration.md").read_text(encoding="utf-8")
    assert "持续集成指南" in guide and "if: always()" in guide
