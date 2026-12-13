"""Exercise the real OpenAI SDK and HTTP stack against a loopback-only endpoint."""

import asyncio
import json

import pytest

from src.application.ai_analyzer import AICodeAnalyzer
from src.application.hybrid_analyzer import HybridCodeAnalyzer
from src.application.local_analyzer import LocalCodeAnalyzer


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [429, 503, "drop"])
async def test_retry_recovers_without_leaking_source(endpoint, status, tmp_path):
    url, requests, replies = endpoint
    replies.extend([status, 200])
    source = tmp_path / "config.py"
    source.write_text('password = "sample-value"')
    ai = AICodeAnalyzer(base_url=url, timeout=8, max_retries=1)
    try:
        result = await ai.analyze_file(source)
        assert result.analysis_status == "completed"
        assert result.security_score == 98
        assert len(requests) == 2
        assert "sample-value" not in json.dumps(requests)
    finally:
        await ai.client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("status,attempts", [(401, 1), (429, 2), (503, 2), ("drop", 2)])
async def test_failure_stops_after_retry_budget(endpoint, tmp_path, status, attempts):
    url, requests, replies = endpoint
    replies.extend([status, status])
    source = tmp_path / "module.py"
    source.write_text("x = 1")
    ai = AICodeAnalyzer(base_url=url, timeout=8, max_retries=1)
    try:
        result = await ai.analyze_file(source)
        assert len(requests) == attempts
        assert result.analysis_status == "error"
        assert "private upstream response" not in str(result.recommendations)
    finally:
        await ai.client.close()


@pytest.mark.asyncio
async def test_stalled_response_preserves_local_findings(endpoint, tmp_path):
    url, requests, replies = endpoint
    replies.extend(["hang"] * 4)
    source = tmp_path / "config.py"
    source.write_text("print(1)")
    ai = AICodeAnalyzer(base_url=url, timeout=1, max_retries=3)
    local = LocalCodeAnalyzer(concurrent_limit=1)
    try:
        analyzer = HybridCodeAnalyzer(ai, local)
        result = await asyncio.wait_for(analyzer.analyze_file(source), timeout=4)
        assert result.analysis_status == "partial"
        assert result.vulnerabilities and result.vulnerabilities[0].line == 1
        assert len(requests) == 1
    finally:
        local.cleanup()
        await ai.client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("valid", [True, False])
async def test_local_model_response_contract(tmp_path, valid):
    import httpx
    from src.application.ai_analyzer import LocalLLMAnalyzer
    from src.core.interfaces import SeverityLevel

    source = tmp_path / "a.py"
    source.write_text("x = 1")
    analyzer = LocalLLMAnalyzer()
    await analyzer.aclose()

    def respond(request):
        assert request.url.path == "/api/generate" and json.loads(request.content)["format"] == "json"
        items = [{"type": "example", "severity": level, "line": 1} for level in ("low", "high")]
        data = {"vulnerabilities": items, "security_score": 81, "recommendations": []}
        return httpx.Response(200, json={"response": json.dumps(data) if valid else "incomplete"})

    analyzer.client = httpx.AsyncClient(base_url="http://localhost", transport=httpx.MockTransport(respond))
    try:
        result = await analyzer.analyze_file(source, SeverityLevel.HIGH)
        if valid:
            assert result.analysis_status == "completed" and result.security_score == 81
            assert [v.severity for v in result.vulnerabilities] == [SeverityLevel.HIGH]
        else:
            assert result.analysis_status == "error" and result.security_score != 100
    finally:
        await analyzer.aclose()
    assert analyzer.get_analyzer_info()["status"] == "inactive"
