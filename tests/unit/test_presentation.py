"""Interactive navigation and report consistency across output formats."""

import json
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest

from main import SecurityAuditCLI
from src.infrastructure.ascii_art import create_border, create_progress_bar
from src.infrastructure.ui_manager import UIManager


@pytest.mark.asyncio
async def test_interactive_navigation_and_scan(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    source = tmp_path / "input file.py"
    source.write_text("value = 1")
    commands = iter(["invalid", "2", "", "3", "", "4", "", "5", "", "1", "", "missing",
                     str(source), "1", "", "back", "0"])
    monkeypatch.setattr("builtins.input", lambda _: next(commands))
    cli = SecurityAuditCLI()
    try:
        assert await cli.initialize()
        monkeypatch.setenv("OPENAI_API_KEY", "sensitive-test-value")
        assert await cli.show_interactive_mode()
        output = capsys.readouterr().out
        assert "sensitive-test-value" not in output
        assert "input file.py" in output and "分析完成" in output
        assert "路径不存在" in output and "无效选择" in output
    finally:
        await cli.cleanup()


@pytest.mark.parametrize("score,label", [(95, "SECURE"), (70, "CAUTION"), (20, "VULNERABLE")])
def test_terminal_output_boundary_conditions(score, label, monkeypatch, capsys):
    ui = UIManager()
    monkeypatch.setattr(ui, "clear_screen", lambda: None)
    ui.show_startup_screen("test-version")
    ui.show_security_badge(score)
    ui.show_progress_bar(0, 0)
    ui.show_progress_bar(10, 5)
    ui.show_status_panel({"source": "example.py"})
    ui.show_mini_dashboard({"files": 10})
    ui.show_error_screen("offline", "err-001")
    ui.show_success_screen({"duration": 2})
    output = capsys.readouterr().out
    assert label in output and "test-version" in output
    assert "100.0%" in output and "200.0%" not in output
    assert "source: example.py" in output and "files: 10" in output
    assert "err-001" in output and "duration: 2" in output
    assert create_progress_bar(-1).endswith("0.0%")
    assert create_progress_bar(110).endswith("100.0%")
    assert len(create_border(24, title="Test").splitlines()[0]) == 24


@pytest.mark.asyncio
@pytest.mark.parametrize("fmt", ["console", "markdown", "html", "json", "xml"])
async def test_partial_report_keeps_findings_and_incomplete_status(fmt, tmp_path, sample_analysis_result):
    cli = SecurityAuditCLI()
    target = tmp_path / f"report.{fmt}"
    args = cli._create_argument_parser().parse_args([".", "-o", str(target), "-f", fmt])
    result = sample_analysis_result
    result.analysis_status = "partial"
    result.security_score = -1
    result.recommendations.insert(0, "offline")
    report = cli._build_analysis_results([result], [Path(result.file_path)], args)
    await cli._generate_reports(report, args)
    data = target.read_text(encoding="utf-8")
    assert result.vulnerabilities[0].type in data
    if fmt == "json":
        assert json.loads(data)["summary"]["failed_files"] == 1
    elif fmt == "xml":
        assert ET.fromstring(data).findtext("Summary/FailedFiles") == "1"
    else:
        assert "未完成" in data and "offline" in data and "-1/100" not in data


@pytest.mark.asyncio
async def test_interactive_snapshot_and_review_return_to_menu(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    (tmp_path / "正常 示例.py").write_text("print(1)")
    (tmp_path / "未完成.py").write_text("def (")
    (tmp_path / "existing.json").write_text("untouched")
    commands = iter([
        "6", "", "7", "", "6", "正常 示例.py", "existing.json",
        "6", '"正常 示例.py"', "reports/first", "6", "未完成.py", "reports/second.json",
        "7", "existing.json", "reports/first.json",
        "7", "reports/first.json", "reports/second.json", "reports/对比",
        "7", "reports/first.json", "reports/first.json", "", "0",
    ])
    monkeypatch.setattr("builtins.input", lambda _: next(commands))
    cli = SecurityAuditCLI()
    try:
        assert await cli.initialize()
        assert await cli.show_interactive_mode()
    finally:
        await cli.cleanup()
    text = capsys.readouterr().out
    assert "文件已存在" in text and "无法对比报告" in text and "已保存对比报告" in text
    assert (tmp_path / "existing.json").read_text() == "untouched"
    assert (tmp_path / "reports/first.json").is_file()
    assert "对比受限" in (tmp_path / "reports/对比.html").read_text(encoding="utf-8")
    assert not list(tmp_path.rglob(".codesentinel/python-cache/*.json"))


def test_invalid_advanced_mode_never_selects_ai(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "invalid")
    assert SecurityAuditCLI()._create_analysis_args("folder", "4") is None


def test_version_contract():
    from src.version import VERSION
    root = Path(__file__).resolve().parents[2]
    assert f'$WrapperVersion = "{VERSION}"' in (root / "codesentinel.ps1").read_text(encoding="utf8")
    pep440 = VERSION.replace("-rc.", "rc")
    assert f'version = "{pep440}"' in (root / "pyproject.toml").read_text(encoding="utf8")
