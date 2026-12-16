"""Run the real entry point outside the checkout with isolated configuration."""

import json
import os
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest


MAIN = Path(__file__).resolve().parents[2] / "main.py"
EXE = os.getenv("CODESENTINEL_TEST_EXE")


def cli(root, *args, code=0, endpoint_url=None):
    env = os.environ.copy()
    env.pop("OPENAI_API_KEY", None)
    if endpoint_url:
        env.update(OPENAI_API_KEY="test-only", OPENAI_API_BASE=endpoint_url,
                   OPENAI_BASE_URL=endpoint_url, MAX_RETRIES="0", REQUEST_TIMEOUT="5")
    command = [EXE] if EXE else [sys.executable, str(MAIN)]
    proc = subprocess.run([*command, *args], cwd=root, env=env,
                          capture_output=True, encoding="utf-8", timeout=60)
    assert proc.returncode == code, proc.stderr
    return proc.stdout


def test_overlap_exclusion_cache_identity_and_clear(tmp_path):
    for name in ["b.py", "a.py", "skip/test.py"]:
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text("print(1)")
    args = [".", "a.py", "--exclude", "skip", "-f", "json", "--workers", "2", "--progress"]
    first = json.loads(cli(tmp_path, *args))
    assert first["summary"]["cache_hits"] == 0
    assert first["scan_metadata"]["scan_duration"] > 0
    assert [item["file_path"] for item in first["results"]] == ["a.py", "b.py"]
    assert json.loads(cli(tmp_path, *args))["summary"]["cache_hits"] == 2
    assert json.loads(cli(tmp_path, *args, "--severity", "high"))["summary"]["cache_hits"] == 0
    assert json.loads(cli(tmp_path, *args, "--no-cache"))["summary"]["cache_hits"] == 0
    cli(tmp_path, "--clear-cache")
    assert json.loads(cli(tmp_path, *args))["summary"]["cache_hits"] == 0


def test_partial_scan_preserves_files_and_fails(tmp_path):
    (tmp_path / "empty.py").touch()
    (tmp_path / "broken.py").write_text("def (")
    report = json.loads(cli(tmp_path, ".", "-f", "json", code=1))
    assert report["summary"]["failed_files"] == 1
    assert [r["analysis_status"] for r in report["results"]] == ["error", "completed"]
    assert len(list(tmp_path.rglob("*.json"))) == 1


def test_reports_and_invalid_options(tmp_path):
    path = tmp_path / "示例.py"
    path.write_text("x = 1")
    cli(tmp_path, ".", "--workers", "-1", code=2)
    cli(tmp_path, ".", "--config", "missing.json", code=1)
    cli(tmp_path, ".", "-o", path.name, code=1)
    assert path.read_text() == "x = 1"
    assert ET.fromstring(cli(tmp_path, ".", "-f", "xml")).tag == "SecurityAuditReport"
    assert cli(tmp_path, ".", "-f", "markdown").startswith("# ")
    cli(tmp_path, ".", "-f", "html", "-o", "out/report.html")
    html = (tmp_path / "out/report.html").read_text(encoding="utf-8")
    assert "示例.py" in html and 'id="filters"' in html
    cli(tmp_path, ".", "-o", "out/report.txt")
    assert "示例.py" in (tmp_path / "out/report.txt").read_text(encoding="utf-8")


def test_config_and_no_key(tmp_path):
    (tmp_path / "a.py").write_text("print(1)")
    config = tmp_path / "custom.json"
    config.write_text(json.dumps({"analyzer": {"cache_enabled": False, "severity_threshold": "high"}}))
    report = json.loads(cli(tmp_path, ".", "--config", config.name, "-f", "json"))
    assert report["summary"]["total_vulnerabilities"] == 0
    assert not (tmp_path / ".codesentinel").exists()
    cli(tmp_path, ".", "--analyzer", "ai", code=1)
    config.write_text('{"analyzer":{"concurrent_limit":0}}')
    cli(tmp_path, ".", "--config", config.name, code=1)


def test_powershell_report_bridge(tmp_path):
    import shlex
    import shutil
    if not shutil.which("pwsh") or (os.name == "nt" and not EXE):
        pytest.skip("Requires PowerShell 7 and a Windows build or POSIX adapter")
    wrapper = tmp_path / "codesentinel.ps1"
    shutil.copy(MAIN.parent / wrapper.name, wrapper)
    shutil.copy(MAIN.parent / "codesentinel.config.json", tmp_path)
    adapter = tmp_path / "CodeSentinel.exe"
    if EXE:
        shutil.copy(EXE, adapter)
    else:
        adapter.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(MAIN))} "$@"\n')
        adapter.chmod(0o700)
    source = tmp_path / "输入 folder"
    source.mkdir()
    (source / "a.py").write_text("print(1)")
    env = os.environ.copy()
    env.pop("OPENAI_API_KEY", None)
    launcher = ["pwsh", "-NoProfile", "-File", wrapper]
    if os.name == "nt":
        launcher = [shutil.copy(MAIN.parent / "codesentinel.cmd", tmp_path)]
    for fmt in ("json", "html", "markdown"):
        output = tmp_path / f"report.{fmt}"
        run = subprocess.run([*launcher, "scan", source,
                              "-AnalyzerMode", "local-only", "-Format", fmt, "-Output", output],
                             cwd=tmp_path, capture_output=True, env=env, timeout=60)
        assert run.returncode == 10, (run.stdout, run.stderr)
        text = output.read_text(encoding="utf-8-sig")
        if fmt == "json":
            findings = json.loads(text)["findings"]
            assert len(findings) == 1 and findings[0]["location"]["file"] == "a.py"
        elif fmt == "html":
            assert text.count("<td>") == 4 and "<td>a.py:1</td>" in text
        else:
            assert "| low | a.py:1 |" in text

    # Compare the real wrapper output without loading any scan configuration.
    (tmp_path / "codesentinel.config.json").write_text("{")
    previous = tmp_path / "report.json"
    compared = subprocess.run(
        [*launcher, "compare", previous, "-DiffFrom", previous,
         "-Format", "json", "-FailOn", "low", "-SummaryOnly"],
        cwd=tmp_path, capture_output=True, env=env, timeout=60,
    )
    assert compared.returncode == 0, (compared.stdout, compared.stderr)
    review = json.loads(compared.stdout)
    assert review["gate"]["decision"] == "pass"
    assert review["summary"]["unchanged"] == 1 and "changes" not in review

    invalid = subprocess.run(
        [*launcher, "compare", previous, "-DiffFrom", previous, "-Format", "xml", "-ErrorFormat", "json"],
        cwd=tmp_path, capture_output=True, env=env, timeout=60,
    )
    assert invalid.returncode == 20 and json.loads(invalid.stdout)["code"] == "COMPARISON_FAILED"


def test_ai_outage_and_recovery_in_cli(tmp_path, endpoint):
    url, requests, replies = endpoint
    replies.extend([503, 200])
    (tmp_path / "demo.py").write_text("value = 1")
    args = ["demo.py", "--analyzer", "ai", "--format", "json"]
    failed = json.loads(cli(tmp_path, *args, endpoint_url=url, code=1))
    assert failed["summary"]["failed_files"] == 1
    assert failed["results"][0]["analysis_status"] == "error"
    recovered = json.loads(cli(tmp_path, *args, endpoint_url=url))
    assert len(requests) == 2 and recovered["summary"]["failed_files"] == 0
    assert recovered["results"][0]["security_score"] == 98


def test_yaml_cli_uses_config_and_rejects_malformed_input(tmp_path):
    (tmp_path / "demo.py").write_text("print(1)")
    config = tmp_path / "settings.yaml"
    config.write_text("analyzer:\n  severity_threshold: high\n  cache_enabled: false\n")
    args = ["demo.py", "--config", config.name, "--format", "json"]
    assert json.loads(cli(tmp_path, *args))["summary"]["total_vulnerabilities"] == 0
    assert not (tmp_path / ".codesentinel").exists()
    config.write_text("analyzer: [")
    assert not cli(tmp_path, *args, code=1)


def test_offline_review_snapshot_and_gate(tmp_path):
    source = tmp_path / "示例 folder"
    source.mkdir()
    file = source / "main.py"
    file.write_text("value = 1")
    before = tmp_path / "previous report.json"
    now = tmp_path / "current report.json"
    output = tmp_path / "reports" / "变化.html"
    cli(tmp_path, str(source), "--no-cache", "-f", "snapshot", "-o", str(before))
    file.write_text("print(1)")
    cli(tmp_path, str(source), "--no-cache", "-f", "json", "-o", str(now))
    raw = json.loads(now.read_text(encoding="utf-8"))["results"][0]
    assert Path(raw["file_path"]).is_absolute() and raw["project_path"] == "示例 folder/main.py"
    # A review may run from an unconfigured or offline CI workspace.
    (tmp_path / "config").mkdir()
    (tmp_path / "config/default.json").write_text("{")
    args = ["compare", str(before), str(now)]
    result = json.loads(cli(tmp_path, *args, "--fail-on-new", "low", "-f", "json", code=11))
    assert result["gate"]["matches"] == result["summary"]["new"] == 1
    assert result["changes"][0]["path"] == "示例 folder/main.py"
    cli(tmp_path, *args, "-f", "html", "-o", str(output), "--fail-on-new", "high")
    html = output.read_text(encoding="utf-8")
    assert "检查通过" in html and "示例 folder/main.py" in html and 'id="query"' in html
    assert not (tmp_path / ".codesentinel").exists()
    original = before.read_bytes()
    cli(tmp_path, *args, "-o", str(before), code=1)
    assert before.read_bytes() == original


def test_incomplete_review_keeps_output_and_blocks_gate(tmp_path):
    file = tmp_path / "a.py"
    file.write_text("print(1)")
    cli(tmp_path, ".", "--no-cache", "-f", "snapshot", "-o", "previous.json")
    file.write_text("def (")
    cli(tmp_path, ".", "--no-cache", "-f", "snapshot", "-o", "current.json", code=1)
    args = ["compare", "previous.json", "current.json", "--fail-on-new", "high"]
    review = json.loads(cli(tmp_path, *args, "-f", "json", code=12))
    assert review["summary"]["unverified"] == 1 and review["summary"]["absent"] == 0
    assert review["coverage"]["reasons"] == ["after_incomplete"]
    (tmp_path / "current.json").write_text("{")
    assert cli(tmp_path, *args, code=2) == ""


def test_single_pass_snapshot_and_engine_alias(tmp_path):
    (tmp_path / "src.py").write_text("x = 1")
    args = ["src.py", "-f", "json"]
    data = json.loads(cli(tmp_path, *args, "--analyzer", "local", "--save-snapshot", "point.json"))
    assert data["summary"]["cache_hits"] == 0
    snapshot = (tmp_path / "point.json").read_bytes()
    assert json.loads(snapshot)["total_files"] == 1
    assert json.loads(cli(tmp_path, *args, "--analyzer", "multi_language"))["summary"]["cache_hits"] == 1
    cli(tmp_path, *args, "--save-snapshot", "point.json", code=1)
    assert (tmp_path / "point.json").read_bytes() == snapshot
