"""Escaped, deterministic offline explorers and safe read-only ZIP inventories."""

from __future__ import annotations

import copy
import html
import json
import re
import shutil
import stat
import subprocess
import zipfile
from html.parser import HTMLParser
from pathlib import Path

import pytest

import aegismark.capsule as capsules
from aegismark.capsule import (
    MANIFEST,
    inspect_capsule_metadata,
    pack_capsule,
    render_capsule_inspection,
    verify_capsule,
)
from aegismark.cli import main
from aegismark.crypto.asymmetric import generate_ed25519_keypair
from aegismark.dataset_stream import stream_sign_jsonl
from aegismark.graph import (
    build_lineage_graph,
    render_lineage_graph,
    render_lineage_html,
)
from aegismark.trust import Keyring

LABELS = [
    'a"b',
    "a'b",
    "a<b",
    "a>b",
    "a&b",
    "a[b]",
    "a{b}",
    "a(b)",
    "a|b",
    "a;b",
    "a=b",
    "a\\b",
    "a\nb",
    "a\rb",
    "a\tb",
    "作品",
    "</script><script>globalThis.pwned=1</script>",
    '"><img src=x onerror=alert(1)>',
    "</pre><svg onload=alert(1)>",
    chr(96) * 3,
    "a\u2028b",
    "a\u2029b",
]


class ReportParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.external = []
        self.handlers = []
        self.scripts = 0
        self.raw = ""
        self.in_raw = False

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "script":
            self.scripts += 1
        if values.get("id") == "raw-json":
            self.in_raw = True
        for key, value in attrs:
            if key in {"src", "href"}:
                self.external.append(value)
            if key.startswith("on"):
                self.handlers.append(key)

    def handle_endtag(self, tag):
        if tag == "pre":
            self.in_raw = False

    def handle_data(self, data):
        if self.in_raw:
            self.raw += data


@pytest.mark.parametrize("label", LABELS)
@pytest.mark.parametrize("field", ["label", "details", "evidence_scope"])
def test_graph_html_escapes_all_untrusted_contexts(label, field):
    graph = build_lineage_graph({"files": [{"path": "asset", "status": "unsigned"}]})
    if field == "evidence_scope":
        graph[field] = label
    else:
        graph["nodes"][0][field] = label
    result = render_lineage_html(graph)
    parser = ReportParser()
    parser.feed(result)
    assert parser.scripts == 1 and parser.external == parser.handlers == []
    assert json.loads(parser.raw) == graph
    assert "Content-Security-Policy" in result and "script-src 'sha256-" in result
    assert render_lineage_graph(graph, "html") == result
    assert result == render_lineage_html(graph)
    if field != "details":
        assert html.escape(label, quote=True) in result


def test_layers_details_and_edges_are_stable_under_input_order():
    receipt = {"algorithm": "HMAC-SHA256", "statement": {}, "signature_b64": "fixture"}
    graph = build_lineage_graph(
        {
            "files": [
                {
                    "path": name,
                    "status": "verified",
                    "inspection": {
                        "receipt": receipt,
                        "checkpoint": {"merkle_root": "a" * 64},
                    },
                }
                for name in ["a.bin", "b.bin"]
            ],
            "policy_results": [{"policy_passed": True}],
        }
    )
    result = render_lineage_html(graph)
    reversed_graph = {
        **graph,
        "nodes": list(reversed(graph["nodes"])),
        "edges": list(reversed(graph["edges"])),
    }
    prefix = "<details><summary>Raw JSON inspector"
    assert (
        result.split(prefix)[0] == render_lineage_html(reversed_graph).split(prefix)[0]
    )
    for node in graph["nodes"]:
        assert 'id="detail-' + node["id"] + '"' in result
    assert len(re.findall('class="edge"', result)) == len(graph["edges"])
    assert "caller-supplied-audit-snapshot" in result
    assert '<input id="search"' in result and '<select id="kind"' in result
    assert "innerHTML" not in result and "fetch(" not in result


@pytest.mark.parametrize("mutation", ["id", "duplicate", "kind", "blank", "edge"])
def test_html_rejects_invalid_graph_structure(mutation):
    graph = build_lineage_graph({"files": [{"path": "asset", "status": "unsigned"}]})
    node = graph["nodes"][0]
    if mutation == "id":
        node["id"] = 'x" onclick="alert(1)'
    elif mutation == "duplicate":
        graph["nodes"].append(copy.deepcopy(node))
    elif mutation == "kind":
        node["kind"] = "unknown"
    elif mutation == "blank":
        node["label"] = " \t"
    else:
        graph["edges"].append(
            {"source": node["id"], "target": "missing", "label": "edge"}
        )
    with pytest.raises(ValueError):
        render_lineage_html(graph)


@pytest.fixture(params=["hmac", "ed25519"])
def capsule_case(tmp_path, request):
    root = tmp_path / "assets"
    root.mkdir()
    (root / "opaque.bin").write_bytes(b"arbitrary model bytes")
    corpus = root / "rows.jsonl"
    corpus.write_bytes(b'{"id":1}\n{"id":2}\n')
    private, public, _ = generate_ed25519_keypair()
    signing = {"secret": "key"} if request.param == "hmac" else {"signing_key": private}
    verifying = {"secret": "key"} if request.param == "hmac" else {"public_key": public}
    stream_sign_jsonl(corpus, timestamp=0, **signing)
    output = tmp_path / "release.aegismark-capsule.zip"
    pack_capsule(root, output, **signing)
    return root, output, signing, verifying, public


def rewrite(path, *, updates=None, extra=None):
    with zipfile.ZipFile(path) as archive:
        members = {i.filename: archive.read(i) for i in archive.infolist()}
    members.update(updates or {})
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, raw in members.items():
            archive.writestr(name, raw)
        if extra is not None:
            archive.writestr(*extra)


def test_inventory_without_key_never_reads_payload_or_extracts(
    capsule_case, monkeypatch
):
    _, output, _, _, _ = capsule_case
    original = zipfile.ZipFile.open

    def guarded(self, name, *args, **kwargs):
        assert getattr(name, "filename", name) == MANIFEST
        return original(self, name, *args, **kwargs)

    def forbidden(*args, **kwargs):
        raise AssertionError("inspection must never stage or extract archive files")

    monkeypatch.setattr(zipfile.ZipFile, "open", guarded)
    monkeypatch.setattr(zipfile.ZipFile, "extract", forbidden)
    monkeypatch.setattr(zipfile.ZipFile, "extractall", forbidden)
    monkeypatch.setattr(capsules, "TemporaryDirectory", forbidden)
    result = inspect_capsule_metadata(output)
    assert result["structure_valid"] and not result["verification_passed"]
    assert result["signature_status"] == "unverified"
    assert result["signature_valid"] is False and not result["key_trusted"]
    assert result["member_count"] == 3
    assert (
        result["role_counts"]["artifact"] == 2 and result["role_counts"]["sidecar"] == 1
    )
    assert all(row["digest_matches"] is None for row in result["members"])
    assert result == inspect_capsule_metadata(output)


def test_trusted_inventory_authenticates_every_member_without_staging(
    capsule_case, monkeypatch
):
    _, output, _, verifying, _ = capsule_case

    def forbidden(*args, **kwargs):
        raise AssertionError("no temporary extraction for inspection")

    monkeypatch.setattr(capsules, "TemporaryDirectory", forbidden)
    result = inspect_capsule_metadata(output, **verifying)
    assert result["verification_passed"] and result["signature_status"] == "verified"
    assert (
        result["signature_valid"] and result["key_trusted"] and result["members_valid"]
    )
    assert all(row["digest_matches"] for row in result["members"])
    assert "embedded evidence semantics not reverified" in result["verification_scope"]


def test_streaming_sidecar_capsule_and_lineage_integration(capsule_case):
    root, output, _, verifying, _ = capsule_case
    assert verify_capsule(output, **verifying)["verification_passed"]
    graph = build_lineage_graph(
        root / "rows.jsonl.aegismark-dataset-stream.json", **verifying
    )
    assert graph["evidence_scope"].startswith("verified-receipt-signature")
    assert "artifact content not re-read" in render_lineage_html(graph)
    capsule_graph = build_lineage_graph(output, **verifying)
    assert capsule_graph["evidence_scope"] == "verified-capsule"


def test_capsule_preserves_explicit_large_jsonl_line_budget(capsule_case):
    root, output, signing, verifying, _ = capsule_case
    corpus = root / "rows.jsonl"
    corpus.write_bytes(b'{"text":"' + b"x" * (1024 * 1024) + b'"}\n')
    stream_sign_jsonl(corpus, max_line_bytes=2 * 1024 * 1024, timestamp=0, **signing)
    pack_capsule(root, output, **signing)
    result = verify_capsule(output, **verifying)
    assert result["verification_passed"], result["reason"]


@pytest.mark.parametrize(
    "name",
    [
        "../outside",
        "/absolute",
        "C:drive",
        "a\\b",
        "a//b",
        "a/./b",
        "a/../b",
        "NUL",
        "COM1.bin",
        "a.",
        "a ",
        "a\x01b",
        "OPAQUE.BIN",
        "opaque.bin/child",
    ],
)
def test_inspection_rejects_unsafe_member_paths_before_trust(capsule_case, name):
    _, output, _, verifying, _ = capsule_case
    rewrite(output, extra=(name, b"hostile member"))
    for options in ({}, verifying):
        result = inspect_capsule_metadata(output, **options)
        assert not result["structure_valid"] and not result["verification_passed"]
        assert result["reason"]


@pytest.mark.parametrize(
    "mutation",
    ["digest", "size", "extra", "manifest", "symlink", "count", "total", "member"],
)
def test_inventory_enforces_archive_and_manifest_bounds(
    capsule_case, mutation, monkeypatch
):
    _, output, _, verifying, _ = capsule_case
    if mutation == "digest":
        rewrite(output, updates={"opaque.bin": b"changed model bytes!!"})
    elif mutation == "size":
        rewrite(output, updates={"opaque.bin": b"different size"})
    elif mutation == "extra":
        rewrite(output, extra=("extra", b"extra"))
    elif mutation == "manifest":
        rewrite(output, updates={MANIFEST: b'{"statement":{}, "statement":{}}'})
    elif mutation == "symlink":
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        rewrite(output, extra=(info, b"target"))
    elif mutation == "count":
        monkeypatch.setattr(capsules, "MAX_MEMBERS", 1)
    elif mutation == "total":
        monkeypatch.setattr(capsules, "MAX_CAPSULE_BYTES", 1)
    else:
        monkeypatch.setattr(capsules, "MAX_MEMBER_BYTES", 1)
    result = inspect_capsule_metadata(output, **verifying)
    assert not result["verification_passed"] and result["reason"]


def test_inventory_explicit_pin_external_revocation_and_bundled_policy(tmp_path):
    root = tmp_path / "assets"
    root.mkdir()
    (root / "opaque.bin").write_bytes(b"opaque")
    private, public, _ = generate_ed25519_keypair()
    _, wrong, _ = generate_ed25519_keypair()
    ring = Keyring.init_keyring(tmp_path / "ring.json")
    record = ring.add_key(public, "publisher", "owner", created_at=0)
    output = tmp_path / "release.aegismark-capsule.zip"
    pack_capsule(root, output, signing_key=private, keyring=ring)
    assert not inspect_capsule_metadata(output)["verification_passed"]
    assert inspect_capsule_metadata(output, keyring=ring)["verification_passed"]
    assert not inspect_capsule_metadata(output, public_key=wrong, keyring=ring)[
        "verification_passed"
    ]
    ring.revoke_key(record.key_id, "compromised", timestamp=1)
    assert not inspect_capsule_metadata(output, public_key=public, keyring=ring)[
        "verification_passed"
    ]
    pack_capsule(root, output, signing_key=private, keyring=ring)
    result = inspect_capsule_metadata(output, public_key=public)
    assert not result["verification_passed"] and not result["key_trusted"]
    assert "revoked" in result["reason"]


@pytest.mark.parametrize("label", LABELS)
def test_capsule_explorer_escapes_arbitrary_report_data(capsule_case, label):
    _, output, _, _, _ = capsule_case
    result = inspect_capsule_metadata(output)
    result["members"][0]["path"] = label
    result["members"][0]["role"] = label
    result["reason"] = label
    rendered = render_capsule_inspection(result, "html")
    parser = ReportParser()
    parser.feed(rendered)
    assert parser.scripts == 1 and parser.external == parser.handlers == []
    assert json.loads(parser.raw) == result
    assert "Signature status: unverified" in rendered
    assert html.escape(label, quote=True) in rendered
    assert render_capsule_inspection(result, "markdown").count(chr(96) * 3) == 2
    assert json.loads(render_capsule_inspection(result)) == result


def test_inspection_cli_formats_and_failed_trust(capsule_case, capsys, tmp_path):
    _, output, _, verifying, public = capsule_case
    arguments = ["capsule", "inspect", "--input", str(output)]
    assert main(arguments) == 0
    assert json.loads(capsys.readouterr().out)["signature_status"] == "unverified"
    key = tmp_path / "public.pem"
    key.write_bytes(public)
    trusted = (
        ["--secret", "key"] if "secret" in verifying else ["--public-key", str(key)]
    )
    assert main([*arguments, *trusted]) == 0
    assert json.loads(capsys.readouterr().out)["verification_passed"]
    assert main([*arguments, "--secret", "wrong"]) == 1
    assert not json.loads(capsys.readouterr().out)["verification_passed"]
    for format in ("markdown", "html"):
        report = tmp_path / ("report." + format)
        assert main([*arguments, "--format", format, "--output", str(report)]) == 0
        assert report.read_text(encoding="utf-8") == capsys.readouterr().out
    assert main([*arguments, "--output", str(output)]) == 2
    capsys.readouterr()
    with pytest.raises(ValueError):
        render_capsule_inspection(inspect_capsule_metadata(output), "pdf")
    graph_output = tmp_path / "graph.html"
    assert (
        main(
            [
                "graph",
                "export",
                "--input",
                str(output),
                *trusted,
                "--format",
                "html",
                "--output",
                str(graph_output),
            ]
        )
        == 0
    )
    assert graph_output.read_text(encoding="utf-8") == capsys.readouterr().out


def test_exact_shipped_javascript_filters_click_keyboard_and_csp(
    capsule_case, tmp_path
):
    node = shutil.which("node")
    if node is None:
        pytest.skip("optional Node runtime is unavailable")
    _, capsule, _, _, _ = capsule_case
    reports = [
        render_lineage_html(
            build_lineage_graph({"files": [{"path": label, "status": "unsigned"}]})
        )
        for label in ("alpha", "beta")
    ]
    reports.append(render_lineage_html(build_lineage_graph({"files": []})))
    reports.append(render_capsule_inspection(inspect_capsule_metadata(capsule), "html"))
    paths = []
    for number, report in enumerate(reports):
        path = tmp_path / ("explorer-" + str(number) + ".html")
        path.write_text(report, encoding="utf-8", newline="\n")
        paths.append(str(path))
    script = Path(__file__).resolve().parents[1] / "scripts/check_offline_explorers.cjs"
    process = subprocess.run(
        [node, str(script), *paths],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert process.returncode == 0, process.stderr
    assert all(
        row["offline"] and row["csp_hash_matches"] for row in json.loads(process.stdout)
    )
