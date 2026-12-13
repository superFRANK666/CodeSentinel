import asyncio
from dataclasses import replace
import json
import subprocess
from unittest.mock import AsyncMock, Mock

import pytest

from src.application.hybrid_analyzer import AnalysisStrategy, HybridCodeAnalyzer
from src.application.local_analyzer import LocalCodeAnalyzer
from src.core.analyzers.javascript_analyzer import JavaScriptAnalyzer
from src.core.analyzers.large_file_analyzer import LargeFileAnalyzer
from src.core.interfaces import SeverityLevel
from src.infrastructure import external_analyzers as external


@pytest.mark.parametrize("size,overlap", [(0, 0), (1, 1), (5, -1), (4, 5)])
def test_chunk_settings_require_forward_progress(size, overlap):
    with pytest.raises(ValueError):
        LargeFileAnalyzer(size, overlap)


@pytest.mark.asyncio
async def test_chunked_analysis_keeps_original_offsets_and_deduplicates(tmp_path):
    source = tmp_path / "large.py"
    source.write_text("x = '中文'\nx = 2\nprint(3)\nx = 4\nx = 5", encoding="utf-8")
    analyzer = LargeFileAnalyzer(chunk_size=3, overlap=1)
    result, missing = await analyzer.analyze_batch([source, tmp_path / "none.py"])
    assert result.analysis_status == "completed" and missing.analysis_status == "error"
    assert result.file_size == source.stat().st_size
    assert result.pre_analysis_info["total_chunks"] == 2
    assert [v.line for v in result.vulnerabilities] == [3]
    assert result.security_score < 100
    analyzer.max_file_size = 4
    assert (await analyzer.analyze_file(source)).analysis_status == "error"


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_all", [False, True])
async def test_failed_chunks_never_receive_a_passing_score(monkeypatch, tmp_path, fail_all):
    source = tmp_path / "large.py"
    source.write_text("print(1)\nx = 2\nx = 3\nx = 4")
    original = LocalCodeAnalyzer._analyze_content

    async def fail(self, content, path, severity):
        if fail_all or path.name.endswith("chunk_1"):
            raise MemoryError()
        return await original(self, content, path, severity)

    monkeypatch.setattr(LocalCodeAnalyzer, "_analyze_content", fail)
    analyzer = LargeFileAnalyzer(chunk_size=2, overlap=0)
    result = await analyzer.analyze_file(source)
    assert result.analysis_status == ("error" if fail_all else "partial")
    assert result.pre_analysis_info["failed_chunks"] == (2 if fail_all else 1)
    assert result.security_score == -1
    assert bool(result.vulnerabilities) != fail_all


@pytest.mark.asyncio
async def test_detector_error_preserves_successful_output(tmp_path):
    source = tmp_path / "item.py"
    source.write_text("print(1)")
    analyzer = LocalCodeAnalyzer(concurrent_limit=1)
    broken = Mock()
    broken.detect_vulnerabilities.side_effect = OSError()
    analyzer.detectors.append(broken)
    try:
        result, missing = await analyzer.analyze_batch([source, tmp_path / "missing.py"])
        assert result.analysis_status == "partial" and result.pre_analysis_info["failed_detectors"]
        assert result.vulnerabilities and result.security_score == -1
        assert missing.analysis_status == "error"
    finally:
        analyzer.cleanup()


@pytest.mark.asyncio
async def test_hybrid_merges_optional_metadata_and_keeps_highest_confidence(sample_analysis_result, tmp_path):
    local = Mock(analyze_file=AsyncMock(return_value=replace(sample_analysis_result, pre_analysis_info=None)))
    better = replace(sample_analysis_result.vulnerabilities[0], confidence=0.99)
    ai = Mock(analyze_file=AsyncMock(return_value=replace(sample_analysis_result, vulnerabilities=[better],
                                                         security_score=80)))
    analyzer = HybridCodeAnalyzer(ai, local)
    results = await analyzer.analyze_batch([tmp_path / "one.py", tmp_path / "two.py"])
    assert [r.analysis_status for r in results] == ["completed", "completed"]
    assert results[0].vulnerabilities == [better] and results[0].security_score == 72
    assert ai.analyze_file.await_count == 2


def test_strategy_counts_control_structures(tmp_path):
    code = "def example():\n    for i in range(10):\n        if i:\n            return i"
    info = AnalysisStrategy.estimate_analysis_complexity(tmp_path / "a.py", code)
    assert info["control_structures"] == 2 and info["function_count"] == 1
    assert AnalysisStrategy.select_optimal_analyzer({}, {"privacy_required": True}) == "local"


@pytest.fixture
def eslint_install(tmp_path, monkeypatch):
    root = tmp_path / "node_modules" / "eslint"
    root.mkdir(parents=True)
    (root / "package.json").write_text('{"name":"eslint","version":"9.0.0"}')
    monkeypatch.setenv("CODESENTINEL_ESLINT_DIR", str(tmp_path))
    monkeypatch.setattr(external.shutil, "which", lambda name: "/tools/node")
    source = tmp_path / "demo.ts"
    source.write_text("export const value: number = 1;")
    return source


@pytest.mark.asyncio
async def test_typescript_adapter_filters_and_preserves_source_location(eslint_install, monkeypatch):
    messages = [{"message": "demo", "severity": 1, "line": 1, "ruleId": "no-unused-vars"}]
    response = subprocess.CompletedProcess([], 0, json.dumps([{"messages": messages}]).encode())
    call = Mock(return_value=response)
    monkeypatch.setattr(external.subprocess, "run", call)
    analyzer = JavaScriptAnalyzer()
    result, missing = await analyzer.analyze_batch([eslint_install, eslint_install.with_name("none.js")])
    assert result.analysis_status == "completed" and missing.analysis_status == "error"
    assert call.call_args.kwargs["input"] == eslint_install.read_bytes()
    assert "export const" in result.vulnerabilities[0].code_snippet
    assert result.security_score == 85
    filtered = await analyzer.analyze_file(eslint_install, SeverityLevel.HIGH)
    assert filtered.vulnerabilities == [] and filtered.security_score == 100


@pytest.mark.parametrize("payload", [b"[]", b"invalid", b'[{"messages":null}]', b'[{"messages":[{"fatal":true}]}]'])
def test_incomplete_eslint_reports_raise(eslint_install, payload, monkeypatch):
    result = subprocess.CompletedProcess([], 0, payload)
    monkeypatch.setattr(external.subprocess, "run", Mock(return_value=result))
    with pytest.raises(external.ExternalAnalyzerError):
        external.run_eslint_analysis(eslint_install)


@pytest.mark.asyncio
async def test_eslint_timeout_is_not_a_finding(eslint_install, monkeypatch):
    monkeypatch.setattr(external.subprocess, "run", Mock(side_effect=subprocess.TimeoutExpired("node", 60)))
    result = await asyncio.wait_for(JavaScriptAnalyzer().analyze_file(eslint_install), 5)
    assert result.analysis_status == "error" and not result.vulnerabilities
