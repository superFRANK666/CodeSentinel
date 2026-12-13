from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from main import SecurityAuditCLI
from src.application.ai_analyzer import AICodeAnalyzer
from src.application.hybrid_analyzer import HybridCodeAnalyzer
from src.application.report_generators import HtmlReportGenerator
from src.core.interfaces import AnalysisResult, SeverityLevel, Vulnerability
from src.infrastructure.cache_manager import FileCacheManager


def completed(path):
    return AnalysisResult(str(path), 1, "completed", [], 100, [], 0.1)


def test_concurrent_writes_ttl_and_safe_cleanup(tmp_path):
    key = "a" * 64
    other = tmp_path / "unrelated.json"
    other.write_text("{}")
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda i: FileCacheManager(tmp_path).cache_result(key, completed(i)), range(60)))
    cache = FileCacheManager(tmp_path)
    assert cache.get_cached_result(key).analysis_status == "completed"
    assert FileCacheManager(tmp_path, ttl=-1).get_cached_result(key) is None
    cache.cache_result(key, completed("a.py"))
    cache.clear_cache()
    assert list(tmp_path.rglob("*.*")) == [other]


def test_html_escapes_dynamic_fields():
    text = "<test>&"
    result = completed(text)
    result.recommendations = [text]
    result.vulnerabilities = [Vulnerability(text, SeverityLevel.HIGH, 1, text, text, text)]
    html = HtmlReportGenerator()._build_html_content({"file_results": [result]})
    assert "<test>" not in html
    assert html.count("&lt;test&gt;&amp;") >= 6
    assert 'data-state="issues"' in html


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", [None, "invalid", "{}", '{"vulnerabilities":[],"security_score":100,"recommendations":[]}'])
async def test_ai_validation_and_redaction(monkeypatch, tmp_path, payload):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    path = tmp_path / "example.py"
    path.write_text('password = "example-value"')
    ai = AICodeAnalyzer()
    create = AsyncMock()
    if payload is None:
        create.side_effect = TimeoutError()
    else:
        create.return_value = SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=payload))])
    ai.client = Mock()
    ai.client.chat.completions.create = create
    result = await ai.analyze_file(path)
    assert "example-value" not in create.call_args.kwargs["messages"][1]["content"]
    assert result.analysis_status == ("completed" if payload and "security_score" in payload else "error")


@pytest.mark.asyncio
async def test_hybrid_preserves_local_result_on_timeout(tmp_path):
    file = tmp_path / "demo.py"
    local, ai = AsyncMock(), AsyncMock()
    result = completed(file)
    result.vulnerabilities = [Vulnerability("demo", SeverityLevel.LOW, 1, "description", "fix", "")]
    local.analyze_file.return_value = result
    ai.analyze_file.side_effect = TimeoutError()
    hybrid = HybridCodeAnalyzer(ai, local)
    hybrid._should_use_ai_analysis = Mock(return_value=True)
    merged = await hybrid.analyze_file(file)
    assert merged.analysis_status == "partial"
    assert len(merged.vulnerabilities) == 1
    local.analyze_file.assert_awaited_once()


def test_interactive_uses_cli_defaults():
    args = SecurityAuditCLI()._create_analysis_args("folder", "1")
    assert "*.py" in args.include and "*.tsx" in args.include
    assert args.analyzer == "multi_language"
