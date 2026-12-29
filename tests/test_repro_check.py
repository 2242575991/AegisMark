"""Strict payload/schema drift, bounded archive inspection and report safety."""

from __future__ import annotations

import bz2
import copy
import gzip
import io
import json
import lzma
import stat
import tarfile
import zipfile
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch

import jsonschema
import pytest

from aegismark.cli import main
from aegismark.repro_check import (
    compare_artifacts,
    render_repro_html,
    render_repro_json,
    render_repro_markdown,
    render_repro_sarif,
    validate_repro_policy,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "field",
    ["timestamp", "created_at", "generated_utc", "build_timestamp", "creationDate"],
)
@pytest.mark.parametrize(
    "values",
    [(0, 1234), (0.5, 1.5), ("2026-01-01T00:00:00Z", "2026-01-02T08:00:00+08:00")],
)
def test_timestamp_drift_requires_explicit_exact_policy_and_preserves_inputs(
    field, values
):
    left, right = (
        {"metadata": {field: values[0]}, "digest": "same"},
        {"metadata": {field: values[1]}, "digest": "same"},
    )
    original = copy.deepcopy((left, right))
    assert not compare_artifacts(left, right)["equivalent"]
    report = compare_artifacts(
        left, right, policy={"volatile_timestamps": ["/metadata/" + field]}
    )
    assert report["equivalent"] and not report["differences"]
    assert (left, right) == original
    assert report == compare_artifacts(
        left, right, policy={"volatile_timestamps": ["/metadata/" + field]}
    )


@pytest.mark.parametrize(
    "field",
    [
        "path",
        "source_path",
        "build_path",
        "working_directory",
        "host_path",
        "output_path",
        "source_root",
        "build_root",
        "cwd",
    ],
)
def test_posix_and_windows_host_paths_require_explicit_policy(field):
    left, right = {field: "/build/host-a/project"}, {field: "C:\\host-b\\project"}
    assert not compare_artifacts(left, right)["equivalent"]
    assert compare_artifacts(left, right, policy={"volatile_paths": ["/" + field]})[
        "equivalent"
    ]


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        False,
        [],
        {},
        "",
        " ",
        "2026-12-30",
        "2026-12-30T01:00:00",
        "invalid",
        -1,
    ],
)
def test_invalid_volatile_timestamps_fail_without_erasing_schema(value):
    with pytest.raises(ValueError):
        compare_artifacts(
            {"timestamp": value},
            {"timestamp": value},
            policy={"volatile_timestamps": ["/timestamp"]},
        )


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        False,
        0,
        [],
        {},
        "",
        " ",
        "relative/file",
        "C:relative",
        "/build\nsecret",
    ],
)
def test_only_absolute_host_path_strings_can_be_normalized(value):
    with pytest.raises(ValueError):
        compare_artifacts(
            {"path": value}, {"path": value}, policy={"volatile_paths": ["/path"]}
        )


@pytest.mark.parametrize(
    "parent",
    [
        "payload",
        "content",
        "watermark",
        "signature",
        "schema",
        "digest",
        "sha256",
        "hash",
        "bit_error",
        "raw_ber",
        "sig",
        "data",
        "value",
        "subject",
        "keyid",
        "key_id",
        "public_key_pem",
    ],
)
@pytest.mark.parametrize("field", ["timestamp", "path"])
def test_explicit_policy_cannot_hide_protected_evidence(parent, field):
    key = "volatile_timestamps" if field == "timestamp" else "volatile_paths"
    with pytest.raises(ValueError, match="security evidence"):
        validate_repro_policy({key: [f"/{parent}/{field}"]})


@pytest.mark.parametrize(
    "field,rule",
    [
        ("payload", "payload"),
        ("payload_sha256", "payload"),
        ("whole_sha256", "digest"),
        ("digest", "digest"),
        ("signature", "signature"),
        ("sig", "signature"),
        ("keyid", "signature"),
        ("schema_version", "schema"),
        ("watermark_ber", "watermark"),
        ("bit_error_rate", "watermark"),
        ("raw_ber", "watermark"),
        ("owner", "content"),
    ],
)
def test_security_and_content_drift_remain_visible_with_unrelated_normalization(
    field, rule
):
    left = {field: "original", "timestamp": 0, "path": "/host-a"}
    right = {field: "changed", "timestamp": 1, "path": "D:\\host-b"}
    report = compare_artifacts(
        left,
        right,
        policy={"volatile_timestamps": ["/timestamp"], "volatile_paths": ["/path"]},
    )
    assert not report["equivalent"]
    assert report["difference_count"] == 1
    assert report["differences"][0]["rule_id"] == "repro." + rule + "_drift"


@pytest.mark.parametrize(
    "values", [(1, 1.0), (1, True), (None, ""), ([], {}), ({}, []), ([1], [1, 2])]
)
def test_equalish_values_do_not_hide_schema_drift(values):
    report = compare_artifacts({"a": values[0]}, {"a": values[1]})
    assert not report["equivalent"]
    assert {r["rule_id"] for r in report["differences"]} == {"repro.schema_drift"}


def test_normalization_retains_original_types_and_missing_fields_fail():
    assert not compare_artifacts(
        {"timestamp": 1},
        {"timestamp": 1.0},
        policy={"volatile_timestamps": ["/timestamp"]},
    )["equivalent"]
    with pytest.raises(ValueError, match="does not exist"):
        compare_artifacts(
            {"timestamp": 1}, {}, policy={"volatile_timestamps": ["/timestamp"]}
        )


@pytest.mark.parametrize(
    "policy",
    [
        None,
        [],
        True,
        {"ignore": ["/"]},
        {"archive_timestamps": 1},
        {"volatile_timestamps": "timestamp"},
        {"volatile_paths": [""]},
        {"volatile_paths": ["/unknown"]},
        {"volatile_paths": ["/path", "/path"]},
        {"volatile_timestamps": ["/a~2b/timestamp"]},
    ],
)
def test_invalid_policies_fail_closed(policy):
    with pytest.raises(ValueError):
        validate_repro_policy(policy)


def _zip(
    path,
    *,
    timestamp=(2026, 1, 1, 0, 0, 0),
    payload=b"payload",
    name="pkg/model.bin",
    mode=0o100644,
    order=False,
):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for member, data in (
            reversed([(name, payload), ("pkg/METADATA", b"Name: fixture\n")])
            if order
            else [(name, payload), ("pkg/METADATA", b"Name: fixture\n")]
        ):
            info = zipfile.ZipInfo(member, timestamp)
            info.filename = info.orig_filename = member
            info.create_system = 3
            info.external_attr = mode << 16
            archive.writestr(info, data)


def _tar(
    path,
    *,
    timestamp=0,
    payload=b"payload",
    name="pkg/model.bin",
    mode=0o644,
    compressed=False,
):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo(name)
        info.size, info.mtime, info.mode = len(payload), timestamp, mode
        archive.addfile(info, io.BytesIO(payload))
    raw = buffer.getvalue()
    if compressed:
        compressed_buffer = io.BytesIO()
        with gzip.GzipFile(
            filename="", mode="wb", fileobj=compressed_buffer, mtime=timestamp
        ) as stream:
            stream.write(raw)
        raw = compressed_buffer.getvalue()
    path.write_bytes(raw)


@pytest.mark.parametrize(
    "extension", [".whl", ".zip", ".aegismark-capsule.zip", ".tar", ".tar.gz"]
)
def test_archives_require_explicit_timestamp_normalization_and_never_hide_payload(
    extension, tmp_path
):
    left, right = tmp_path / ("left" + extension), tmp_path / ("right" + extension)
    if extension.endswith("zip") or extension == ".whl":
        _zip(left)
        _zip(right, timestamp=(2026, 1, 2, 0, 0, 0))
    else:
        _tar(left, compressed=extension.endswith("gz"))
        _tar(right, timestamp=1234, compressed=extension.endswith("gz"))
    assert not compare_artifacts(left, right)["equivalent"]
    report = compare_artifacts(left, right, policy={"archive_timestamps": True})
    assert report["equivalent"]
    assert report["left"]["sha256"] != report["right"]["sha256"]
    if extension.endswith("zip") or extension == ".whl":
        _zip(right, timestamp=(2026, 1, 2, 0, 0, 0), payload=b"changed")
    else:
        _tar(
            right,
            timestamp=1234,
            payload=b"changed",
            compressed=extension.endswith("gz"),
        )
    drift = compare_artifacts(left, right, policy={"archive_timestamps": True})
    assert not drift["equivalent"]
    assert "repro.payload_drift" in {r["rule_id"] for r in drift["differences"]}


@pytest.mark.parametrize("kind", ["zip", "tar"])
@pytest.mark.parametrize("change", ["name", "mode"])
def test_archive_names_and_modes_are_strict_even_with_timestamp_policy(
    kind, change, tmp_path
):
    left, right = tmp_path / ("left." + kind), tmp_path / ("right." + kind)
    writer = _zip if kind == "zip" else _tar
    writer(left)
    writer(
        right,
        **(
            {"name": "pkg/other.bin"}
            if change == "name"
            else {"mode": 0o100755 if kind == "zip" else 0o755}
        ),
    )
    assert not compare_artifacts(left, right, policy={"archive_timestamps": True})[
        "equivalent"
    ]


def test_archive_order_is_representation_only_and_schema_type_remains_strict(tmp_path):
    left, right = tmp_path / "left.whl", tmp_path / "right.whl"
    _zip(left)
    _zip(right, order=True)
    report = compare_artifacts(left, right)
    assert (
        report["equivalent"] and report["left"]["sha256"] != report["right"]["sha256"]
    )
    with pytest.raises(ValueError, match="structured JSON"):
        compare_artifacts(left, right, policy={"volatile_paths": ["/path"]})


def test_optional_gzip_filename_is_supported_preserved_and_timestamp_policy_is_narrow(
    tmp_path,
):
    plain = tmp_path / "source.tar"
    _tar(plain)
    raw = plain.read_bytes()

    def write(path, name, timestamp):
        buffer = io.BytesIO()
        with gzip.GzipFile(
            filename=name, fileobj=buffer, mode="wb", mtime=timestamp
        ) as stream:
            stream.write(raw)
        path.write_bytes(buffer.getvalue())

    left, right = tmp_path / "left.tar.gz", tmp_path / "right.tar.gz"
    write(left, "release.tar", 0)
    write(right, "release.tar", 123)
    assert not compare_artifacts(left, right)["equivalent"]
    assert compare_artifacts(left, right, policy={"archive_timestamps": True})[
        "equivalent"
    ]
    write(right, "different.tar", 123)
    assert not compare_artifacts(left, right, policy={"archive_timestamps": True})[
        "equivalent"
    ]
    corrupt = bytearray(left.read_bytes())
    corrupt[-8] ^= 1
    right.write_bytes(corrupt)
    with pytest.raises(ValueError, match="checksum"):
        compare_artifacts(left, right)
    right.write_bytes(left.read_bytes() + left.read_bytes())
    with pytest.raises(ValueError, match="concatenated"):
        compare_artifacts(left, right)


@pytest.mark.parametrize(
    "suffix,compress", [(".tar.bz2", bz2.compress), (".tar.xz", lzma.compress)]
)
def test_bounded_bzip2_xz_tarballs_are_supported(tmp_path, suffix, compress):
    plain = tmp_path / "plain.tar"
    _tar(plain)
    left, right = tmp_path / ("left" + suffix), tmp_path / ("right" + suffix)
    left.write_bytes(compress(plain.read_bytes()))
    right.write_bytes(left.read_bytes())
    assert compare_artifacts(left, right)["equivalent"]
    right.write_bytes(left.read_bytes() + b"trailing-data")
    with pytest.raises(ValueError, match="trailing"):
        compare_artifacts(left, right)


def test_zip_prefix_and_trailer_payload_and_local_headers_are_not_ignored(tmp_path):
    left, right = tmp_path / "left.zip", tmp_path / "right.zip"
    _zip(left)
    right.write_bytes(left.read_bytes() + b"hidden payload")
    assert not compare_artifacts(left, right)["equivalent"]
    right.write_bytes(b"prefix payload" + left.read_bytes())
    assert not compare_artifacts(left, right)["equivalent"]


@pytest.mark.parametrize(
    "names",
    [
        ("CON", "safe"),
        ("a.", "safe"),
        ("a ", "safe"),
        ("dir", "dir/file"),
        ("caf\u00e9", "cafe\u0301"),
    ],
)
def test_cross_platform_device_names_and_unicode_or_prefix_collisions_reject(
    tmp_path, names
):
    path = tmp_path / "ambiguous.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for name in names:
            archive.writestr(name, b"fixture")
    with pytest.raises(ValueError):
        compare_artifacts(path, path)


@pytest.mark.parametrize(
    "name", ["../escape", "/absolute", "C:/drive", "a\\b", "a/./b", "a//b", "a/../b"]
)
@pytest.mark.parametrize("kind", ["zip", "tar"])
def test_archive_traversal_and_ambiguous_names_reject_without_extraction(
    name, kind, tmp_path
):
    path = tmp_path / ("unsafe." + kind)
    writer = _zip if kind == "zip" else _tar
    writer(path, name=name)
    with (
        patch.object(
            zipfile.ZipFile,
            "extractall",
            side_effect=AssertionError("extraction forbidden"),
        ),
        patch.object(
            tarfile.TarFile,
            "extractall",
            side_effect=AssertionError("extraction forbidden"),
        ),
        pytest.raises(ValueError, match="unsafe"),
    ):
        compare_artifacts(path, path)


def test_duplicate_members_links_corrupt_archives_and_expanded_limits_reject(
    tmp_path, monkeypatch
):
    path = tmp_path / "unsafe.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("A", b"one")
        archive.writestr("a", b"two")
    with pytest.raises(ValueError, match="duplicate"):
        compare_artifacts(path, path)
    _zip(path, mode=stat.S_IFLNK | 0o777)
    with pytest.raises(ValueError, match="unsafe"):
        compare_artifacts(path, path)
    path.write_bytes(b"invalid zip")
    with pytest.raises(ValueError, match="invalid archive"):
        compare_artifacts(path, path)
    _zip(path, payload=b"a" * 100)
    monkeypatch.setattr("aegismark._provenance_input.MAX_JSON_BYTES", 64)
    with pytest.raises(ValueError, match="oversized"):
        compare_artifacts(path, path)
    tar_path = tmp_path / "link.tar"
    with tarfile.open(tar_path, "w") as archive:
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../target"
        archive.addfile(link)
    with pytest.raises(ValueError, match="links"):
        compare_artifacts(tar_path, tar_path)


def test_binary_jsonl_and_json_semantics_and_duplicate_key_rejection(tmp_path):
    left, right = tmp_path / "left.bin", tmp_path / "right.bin"
    left.write_bytes(b"model\x00\x01")
    right.write_bytes(left.read_bytes())
    assert compare_artifacts(left, right)["equivalent"]
    right.write_bytes(b"model\x00\x02")
    assert (
        compare_artifacts(left, right)["differences"][0]["rule_id"]
        == "repro.payload_drift"
    )
    left, right = tmp_path / "left.json", tmp_path / "right.json"
    left.write_text('{"a":1,"b":2}', encoding="utf-8")
    right.write_text('{\n "b":2, "a":1\n}', encoding="utf-8")
    assert compare_artifacts(left, right)["equivalent"]
    right.write_text('{"a":1,"a":2}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate"):
        compare_artifacts(left, right)
    rows_a, rows_b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    rows_a.write_text('{"text":"row-one"}\n{"text":"row-two"}\n', encoding="utf-8")
    rows_b.write_text('{"text":"row-two"}\n{"text":"row-one"}\n', encoding="utf-8")
    assert not compare_artifacts(rows_a, rows_b)["equivalent"]


def test_report_difference_limit_retains_exact_count():
    report = compare_artifacts(
        {str(i): 0 for i in range(4100)}, {str(i): 1 for i in range(4100)}
    )
    assert report["difference_count"] == 4100
    assert report["differences_truncated"]
    assert len(report["differences"]) == 4096


class _HTMLSafety(HTMLParser):
    def __init__(self, content):
        super().__init__()
        self.executable, self.network = [], []
        self.feed(content)

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "iframe", "object", "img", "svg"}:
            self.executable.append(tag)
        for key, value in attrs:
            if key.startswith("on") or key in {"src", "href"}:
                self.network.append((key, value))


def test_all_reports_are_deterministic_schema_valid_and_html_markdown_escaped():
    injected = (
        '</pre><script>alert("x")</script><img src="https://example.invalid/">|`*[]'
    )
    report = compare_artifacts(
        {"owner": injected, "a/b~c": 0}, {"owner": "other", "a/b~c": 1}
    )
    assert "/a~1b~0c" in {r["path"] for r in report["differences"]}
    for renderer in (
        render_repro_json,
        render_repro_markdown,
        render_repro_sarif,
        render_repro_html,
    ):
        assert renderer(report) == renderer(copy.deepcopy(report))
    sarif = json.loads(render_repro_sarif(report))
    jsonschema.Draft7Validator(
        json.loads((ROOT / "tests/fixtures/sarif-schema-2.1.0.json").read_bytes())
    ).validate(sarif)
    assert sarif["runs"][0]["results"][0]["properties"]["path"] == "/a~1b~0c"
    page = render_repro_html(report)
    parser = _HTMLSafety(page)
    assert not parser.executable and not parser.network
    assert "&lt;script&gt;" in page
    assert "default-src 'none'" in page
    markdown = render_repro_markdown(report)
    assert "<script>" not in markdown and "&#124;" in markdown and "&#96;" in markdown
    empty = json.loads(render_repro_sarif(compare_artifacts({}, {})))
    assert empty["runs"][0]["results"] == []


@pytest.mark.parametrize("format", ["json", "markdown", "sarif", "html"])
def test_cli_formats_exit_status_and_output_alias_safety(tmp_path, capsys, format):
    left, right, output, policy = [
        tmp_path / name
        for name in ("left.json", "right.json", "report.out", "policy.json")
    ]
    left.write_text('{"timestamp":0,"digest":"same"}', encoding="utf-8")
    right.write_text('{"timestamp":1,"digest":"same"}', encoding="utf-8")
    policy.write_text('{"volatile_timestamps":["/timestamp"]}', encoding="utf-8")
    command = [
        "repro-check",
        "--left",
        str(left),
        "--right",
        str(right),
        "--format",
        format,
    ]
    assert main(command) == 1
    capsys.readouterr()
    assert main([*command, "--policy", str(policy), "--output", str(output)]) == 0
    assert output.read_text(encoding="utf-8") == capsys.readouterr().out
    for target in (left, right, policy):
        before = target.read_bytes()
        assert main([*command, "--policy", str(policy), "--output", str(target)]) == 2
        assert target.read_bytes() == before
        capsys.readouterr()
    policy.write_text('{"ignore":["digest"]}', encoding="utf-8")
    assert main([*command, "--policy", str(policy)]) == 2
