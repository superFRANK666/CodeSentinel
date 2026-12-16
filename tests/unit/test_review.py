"""Review two stored artifacts without initializing a scanner or reading project files."""

import hashlib
import json
from dataclasses import replace
from random import Random

import pytest

from src.application.review.cli import compare_cli
from src.application.review.diff import compare
from src.application.review.inputs import (
    LEVELS,
    SNAPSHOT,
    Finding,
    Report,
    ReportError,
    read_report,
    relative_path,
    snapshot_document,
)
from src.application.review.render import render
from src.infrastructure.report_output import report_target


def finding(line=9, severity="medium", rule="Review", anchor="", path="module.py"):
    return Finding(path, rule, severity, line, 1, anchor)


def report(*items, **files):
    paths = {item.path: "completed" for item in items} or {"module.py": "completed"}
    return Report("python", "multi_language", "low", list(items), {**paths, **files})


def test_comparison_and_gate_count_new_and_escalations_only():
    previous = report(
        finding(9, "medium"),
        finding(2, "high"),
        finding(3, "critical"),
        finding(4, "high"),
        finding(8, anchor="move"),
    )
    current = report(
        finding(9, "high"),
        finding(2, "low"),
        finding(3, "critical"),
        finding(12, "high"),
        finding(14, "low"),
        finding(17, anchor="move"),
    )
    review = compare(previous, current, "high")
    assert review["summary"] == {
        "before": 5,
        "after": 6,
        "new": 2,
        "absent": 1,
        "unchanged": 2,
        "escalated": 1,
        "reduced": 1,
        "unverified": 0,
        "moved": 1,
    }
    assert review["gate"] == {"decision": "fail", "threshold": "high", "matches": 2, "exit_code": 11}
    assert review["coverage"]["complete"]
    assert [item["status"] for item in review["changes"] if item["triggers_gate"]] == [
        "new",
        "escalated",
    ]
    assert sum(review["severity"]["before"].values()) == 5
    moved = next(c for c in review["changes"] if c["after"] and c["after"]["line"] == 17)
    assert moved["status"] == "unchanged" and moved["before"]["line"] == 8
    assert compare(previous, current, "critical")["gate"]["decision"] == "pass"
    assert compare(previous, current)["gate"]["decision"] == "off"
    assert compare(previous, current, "info")["gate"]["matches"] == 3
    with pytest.raises(ReportError):
        compare(previous, current, "no-such-level")


def test_replacements_repeated_findings_and_ambiguous_moves():
    a = finding(anchor="same")
    b = replace(a, line=11)
    c = replace(a, line=20)
    counts = compare(report(a), report(b, c))["summary"]
    assert counts["new"] == 2 and counts["absent"] == 1 and not counts["moved"]
    counts = compare(report(a, b), report(b, c))["summary"]
    assert counts["unchanged"] == 2 and counts["moved"] == 1
    counts = compare(report(a), report(replace(a, anchor="replacement")))["summary"]
    assert counts["absent"] == counts["new"] == 1
    counts = compare(report(a), report(finding()))["summary"]
    assert counts["unchanged"] == 1  # old reports may omit snippets
    counts = compare(report(a, a), report(a, a, a))["summary"]
    assert counts["unchanged"] == 2 and counts["new"] == 1
    changed = replace(a, severity="critical")
    review = compare(report(a, changed), report(changed, changed), "high")
    assert review["gate"]["matches"] == review["summary"]["escalated"] == 1


def test_determinism_and_preservation_under_permutations():
    rng = Random(883)
    for _ in range(50):

        def sample():
            return [
                finding(rng.randint(1, 5), rng.choice(LEVELS), anchor=rng.choice(("", "a", "b")))
                for _ in range(28)
            ]

        a, b = sample(), sample()
        result = compare(report(*a), report(*b), "medium")
        rng.shuffle(a)
        rng.shuffle(b)
        assert compare(report(*a), report(*b), "medium") == result
        assert sum(c["before"] is not None for c in result["changes"]) == len(a)
        assert sum(c["after"] is not None for c in result["changes"]) == len(b)
        assert compare(report(*a), report(*reversed(a)))["summary"]["unchanged"] == len(a)


def test_missing_or_partial_files_do_not_imply_resolution():
    old = report(
        finding(), finding(path="missing.py"), finding(path="kept.py"), **{"old.py": "partial"}
    )
    new = report(
        finding(path="old.py"),
        finding(path="new.py", severity="high"),
        **{"module.py": "error", "kept.py": "completed"},
    )
    review = compare(old, new, "high")
    assert review["gate"] == {"decision": "blocked", "exit_code": 12, "matches": 1, "threshold": "high"}
    assert review["summary"]["absent"] == 1
    assert review["summary"]["unverified"] == 3
    assert [item["path"] for item in review["coverage"]["files"]] == [
        "missing.py",
        "module.py",
        "old.py",
    ]
    assert review["coverage"]["reasons"] == ["after_incomplete", "before_incomplete", "missing_files"]
    assert "待核实" in render(review, "markdown")
    assert "受影响的文件" in render(review, "html")
    assert "missing.py" in render(review, "console")


@pytest.mark.parametrize(
    "field,value,reason",
    [
        ("minimum", "high", "severity_changed"),
        ("engine", "hybrid", "engine_changed"),
        ("scope_digest", "other", "scope_changed"),
        ("policy", "more", "policy_changed"),
        ("minimum", None, "unknown_minimum"),
    ],
)
def test_incompatible_inputs_block_pass(field, value, reason):
    a, b = report(finding()), replace(report(), **{field: value})
    review = compare(a, b)
    assert review["gate"]["exit_code"] == 12 and reason in review["coverage"]["reasons"]
    assert review["summary"]["unverified"] == 1
    assert not review["summary"]["absent"]


def test_empty_legacy_and_minimum_levels_are_conservative():
    a = replace(report(), files={})
    assert compare(a, a)["coverage"]["reasons"] == ["empty_scope"]
    a = replace(report(), minimum="high")
    assert compare(a, a, "medium")["coverage"]["reasons"] == ["below_minimum"]
    assert compare(a, a, "high")["gate"]["decision"] == "pass"
    a = replace(report(finding()), minimum=None)
    b = replace(report(), minimum=None)
    assert compare(a, b)["summary"]["unverified"] == 1
    assert compare(b, a)["summary"]["new"] == 1
    with pytest.raises(ReportError):
        compare(a, replace(a, source="wrapper"))


@pytest.mark.parametrize("fmt", ["console", "json", "markdown", "html"])
def test_aggregate_mode_never_serializes_rule_names_or_paths(fmt):
    a = report(finding(rule="private_label", anchor="private_digest", path="private_path"))
    review = compare(a, report(), "high", summary_only=True)
    assert "changes" not in review and "files" not in review["coverage"]
    assert "private_" not in render(review, fmt)
    assert "private_digest" not in render(compare(a, report()), fmt)


def test_untrusted_labels_cannot_change_html_or_markdown_structure():
    label = '<b title="x">markup</b>|[x](sample) @team'
    path = "文件<name>.py"
    review = compare(report(), report(finding(rule=label, path=path)))
    html = render(review, "html")
    assert label not in html and path not in html and "文件&lt;name&gt;" in html
    assert html.count("<script>") == 1 and "default-src 'none'" in html and "innerHTML" not in html
    text = render(review, "markdown")
    assert "&#124;" in text and "[x](sample)" not in text and "@team" not in text
    assert label not in text and "文件&lt;name&gt;" in text
    assert "两次报告均未记录条目" in render(compare(report(), report()), "html")


@pytest.mark.parametrize(
    "name,root,expected",
    [
        ("./目录/main.py", None, "目录/main.py"),
        ("lib\\widget.py", None, "lib/widget.py"),
        ("C:\\CI\\app\\widgets\\main.py", "c:/ci/app", "widgets/main.py"),
        ("//share/drive/app/lib.py", "//share/drive/app", "lib.py"),
        ("/opt/build/src/A.py", "/opt/build/", "src/A.py"),
        ("prefix/sub/file.py", "prefix", "sub/file.py"),
    ],
)
def test_portable_paths_never_require_local_files(name, root, expected):
    assert relative_path(name, root) == expected


@pytest.mark.parametrize(
    "name,root",
    [
        ("../private.py", None),
        ("C:relative.py", None),
        ("D:/abs.py", None),
        (".", None),
        ("/abs/path", None),
        ("a", "other"),
        ("a", ".."),
        ("dir/\nfile", None),
        ("dir/\u202eabc", None),
        ("", None),
        (None, None),
    ],
)
def test_ambiguous_paths_fail(name, root):
    with pytest.raises(ReportError):
        relative_path(name, root)


def test_snapshot_projection_and_json_round_trip(tmp_path, sample_analysis_result):
    item = sample_analysis_result
    item.file_path = str(tmp_path / "demo.py")
    item.vulnerabilities[0].code_snippet = "do not publish"
    summary = {
        "project_root": tmp_path,
        "total_vulnerabilities": len(item.vulnerabilities),
        "analysis_engine": "local",
        "minimum_severity": "low",
    }
    doc = snapshot_document({"scan_summary": summary, "file_results": [item]})
    text = json.dumps(doc)
    assert doc["schema"] == SNAPSHOT and "do not publish" not in text and str(tmp_path) not in text
    assert "description" not in text and "remediation" not in text
    path = tmp_path / "report.json"
    path.write_text(text, encoding="utf-8-sig")
    data = read_report(path)
    assert data.engine == "multi_language" and data.files == {"demo.py": "completed"}
    assert data.findings[0].anchor == hashlib.sha256(b"do not publish").hexdigest()
    item.file_path = str(tmp_path.parent / "outside.py")
    with pytest.raises(ReportError):
        snapshot_document({"scan_summary": summary, "file_results": [item]})


def test_wrapper_scope_filters_and_analyzer_options(tmp_path):
    source = {
        "metadata": {"analyzer_mode": "local-only"},
        "effective_config": {"min_severity": "info"},
        "scan_summary": {
            "findings_total": 1,
            "status": "completed",
            "scan_mode": "full",
            "completeness": "full",
        },
        "diagnostics": {
            "scope": {"selected_digest": "fileset", "selected_files": 1, "analyzed_files": 1}
        },
        "findings": [
            {
                "location": {"file": "app.py", "line": 4, "column": 2},
                "rule_id": "group",
                "severity": "low",
                "normalized_severity": "medium",
                "evidence": "not for output",
            }
        ],
    }
    path = tmp_path / "wrapper.json"
    path.write_text(json.dumps(source))
    before = read_report(path)
    review = compare(before, before, "high")
    assert review["summary"]["unchanged"] == 1
    assert "not for output" not in render(review, "json") and "中危 · L4:2" in render(review, "console")
    source["scan_summary"].update(completeness="partial", scan_mode="incremental")
    source["diagnostics"].update(baseline={"status": "loaded"})
    source["diagnostics"]["scope"]["analyzed_files"] = 0
    source["effective_config"]["policy_disabled_categories"] = ["category"]
    path.write_text(json.dumps(source))
    assert compare(before, read_report(path))["coverage"]["reasons"] == [
        "baseline_filter",
        "incomplete_scan",
        "incomplete_scope",
        "incremental_scan",
        "policy_changed",
    ]


@pytest.mark.parametrize(
    "bad",
    [
        '{"schema":"a","schema":"b"}',
        "{",
        "null",
        "[]",
        "{}",
        '{"results":null}',
        '{"schema":"codesentinel.snapshot.v2"}',
        '{"findings": []}',
    ],
)
def test_invalid_artifacts_do_not_produce_a_clean_report(bad, tmp_path):
    path = tmp_path / "invalid.json"
    path.write_text(bad)
    with pytest.raises(ReportError):
        read_report(path)


def test_bad_counts_duplicate_files_and_inconsistent_artifacts(tmp_path, monkeypatch):
    entry = {"status": "completed", "path": "main.py", "findings": []}
    source = {
        "schema": SNAPSHOT,
        "analysis_engine": "local",
        "minimum_severity": "low",
        "total_files": 1,
        "total_findings": 0,
        "files": [entry],
    }
    path = tmp_path / "invalid.json"
    for invalid in (
        {"files": [entry, entry]},
        {"total_files": 2},
        {"total_files": True},
        {"files": {}},
        {"files": [dict(entry, findings=[{"anchor": "invalid"}])]},
        {"analysis_engine": "invented"},
    ):
        path.write_text(json.dumps({**source, **invalid}))
        with pytest.raises(ReportError):
            read_report(path)
    monkeypatch.setattr("src.application.review.inputs.MAX_BYTES", 1)
    with pytest.raises(ReportError):
        read_report(path)


def test_temporary_output_is_removed_after_error(tmp_path):
    file = tmp_path / "result.html"
    file.write_text("original")
    with pytest.raises(OSError):
        with report_target(file, []) as temporary:
            temporary.write_text("partial output")
            raise OSError("no space")
    assert file.read_text() == "original" and list(tmp_path.iterdir()) == [file]


def test_cli_missing_files_keep_stdout_clean(tmp_path, capsys):
    with pytest.raises(SystemExit) as error:
        compare_cli([str(tmp_path / "missing"), "another"])
    assert error.value.code == 2
    result = capsys.readouterr()
    assert result.out == "" and "missing" in result.err
