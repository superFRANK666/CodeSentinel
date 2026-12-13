"""Resource constraints, bounded caches and monitoring under sustained use."""

from concurrent.futures import ThreadPoolExecutor
import asyncio
import threading
import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from main import SecurityAuditCLI
from src.core.interfaces import ICodeAnalyzer
from src.infrastructure import monitoring
from src.infrastructure.cache_manager import FileCacheManager, MemoryCacheManager
from src.infrastructure.progress_reporter import ProgressReporterFactory


@pytest.mark.asyncio
async def test_one_worker_limits_detector_pool_and_cache_failure_is_nonfatal(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    (tmp_path / ".codesentinel").write_text("cache unavailable")
    (tmp_path / "demo.py").write_text("print(1)")
    cli = SecurityAuditCLI()
    try:
        assert await cli.initialize(workers=1)
        assert cli.container.resolve(ICodeAnalyzer, "local").concurrent_limit == 1
        args = cli._create_argument_parser().parse_args([".", "-f", "json", "-o", "result.json"])
        assert await cli.run_analysis(args)
        data = json.loads((tmp_path / "result.json").read_text(encoding="utf-8"))
        assert data["summary"]["cache_hits"] == 0
        assert data["summary"]["total_vulnerabilities"] == 1
    finally:
        await cli.cleanup()


@pytest.mark.asyncio
async def test_cache_reuses_single_detector_thread(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    paths = [tmp_path / f"demo{i}.py" for i in range(20)]
    for path in paths:
        path.write_text("value = 1")
    cli = SecurityAuditCLI()
    try:
        assert await cli.initialize(workers=1)
        pool = cli.container.resolve(ICodeAnalyzer, "local").executor
        thread = await asyncio.get_running_loop().run_in_executor(pool, threading.get_ident)
        calls = []

        def track(method):
            def wrapped(*args):
                calls.append(threading.get_ident())
                return method(*args)
            return wrapped

        for name in ("get_cached_result", "cache_result"):
            monkeypatch.setattr(cli.cache_manager, name, track(getattr(cli.cache_manager, name)))
        args = cli._create_argument_parser().parse_args([".", "--workers", "1"])
        for hits in (0, len(paths)):
            result = await cli._analyze_files(paths, args, 1)
            assert result["scan_summary"]["cache_hits"] == hits
        assert calls == [thread] * (3 * len(paths))
    finally:
        await cli.cleanup()


def test_streaming_metrics_thread_safety_and_snapshot(monkeypatch):
    collector = monitoring.MetricsCollector()
    monkeypatch.setattr(monitoring.psutil, "cpu_percent", lambda interval: 42)
    def record(i):
        collector.record_file_analysis(i % 2, 10)
        collector.record_ai_api_call(1 + i % 2, i % 2 == 0)
        collector.record_cache_operation(i % 2 == 1)

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(record, range(2000)))
    metrics = collector.get_metrics()
    assert metrics.total_files_analyzed == metrics.ai_api_calls == 2000
    assert metrics.ai_api_success_rate == metrics.cache_hit_rate == 50
    assert metrics.average_analysis_time == 0.5 and metrics.files_per_second == 2
    assert metrics.ai_average_response_time == pytest.approx(1.5)
    assert metrics.cpu_usage_percent == 42
    collector.record_cache_operation(False)
    assert metrics.cache_misses == 1000
    collector.reset_metrics()
    assert collector.get_metrics().total_files_analyzed == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("free,used,status", [(30, 50, "healthy"), (18, 85, "warning"),
                                               (5, 85, "unhealthy"), (30, 95, "unhealthy")])
async def test_resource_health_and_export(monkeypatch, tmp_path, free, used, status):
    monkeypatch.setattr(monitoring.psutil, "disk_usage", lambda _: SimpleNamespace(total=100, free=free))
    memory = SimpleNamespace(percent=used, used=used * 1024**2, available=(100-used)*1024**2)
    monkeypatch.setattr(monitoring.psutil, "virtual_memory", lambda: memory)
    output = tmp_path / "logs/metrics.json"
    service = monitoring.init_monitoring(str(output))
    try:
        assert monitoring.get_monitoring() is service
        health = await service.health_checker.run_health_checks()
        assert health["status"] == status
        assert service.get_monitoring_report()["health"] == health
        service.save_metrics_to_file()
        assert json.loads(output.read_text())["metrics"]["memory_usage_mb"] == used
        with pytest.raises(ValueError):
            service.start_monitoring(interval=0)
        service.start_monitoring()
        service.start_monitoring()
    finally:
        monitoring.cleanup_monitoring()
    assert monitoring.get_monitoring() is None


@pytest.mark.asyncio
async def test_health_check_exception_does_not_cancel_other_checks():
    checker = monitoring.HealthChecker()

    async def offline():
        raise OSError("offline")

    checker.register_check("network", offline)
    checker.register_check("local", lambda: {"status": "healthy"})
    result = await checker.run_health_checks()
    assert result["status"] == "unhealthy"
    assert result["checks"]["network"]["status"] == "error"
    assert result["checks"]["local"]["status"] == "healthy"


def test_memory_cache_update_does_not_evict_other_keys(sample_analysis_result, monkeypatch):
    clock = [0]
    monkeypatch.setattr("src.infrastructure.cache_manager.time.time", lambda: clock[0])
    disabled = MemoryCacheManager(max_size=0)
    disabled.cache_result("a", sample_analysis_result)
    assert disabled.get_cache_stats()["cache_size"] == 0
    cache = MemoryCacheManager(max_size=2, ttl=30)
    for key in ("a", "b", "b"):
        cache.cache_result(key, sample_analysis_result)
    assert cache.get_cached_result("a") == sample_analysis_result
    cache.cache_result("c", sample_analysis_result)
    assert cache.get_cached_result("a") is None
    clock[0] = 31
    assert cache.get_cached_result("c") is None
    cache.clear_cache()
    assert cache.get_cache_stats()["cache_size"] == 0


def test_disk_cache_roundtrip_corruption_expiry_and_source_edits(tmp_path, sample_analysis_result):
    path = tmp_path / "sample.py"
    path.write_text("value = 1")
    key = hashlib.sha256(path.read_bytes()).hexdigest()
    cache = FileCacheManager(tmp_path / "cache")
    assert cache.get_cache_stats()["file_cache_count"] == 0
    cache.cache_result(key, sample_analysis_result)
    assert cache.get_cached_result(key) == sample_analysis_result
    assert cache.is_cache_valid(path, key)
    assert cache.get_cache_stats()["total_cache_size"] > 0
    path.write_text("value = 2")
    assert not cache.is_cache_valid(path, key)
    entry = next(cache.cache_dir.rglob("*.json"))
    entry.write_text("{")
    assert cache.get_cached_result(key) is None
    cache.cache_result(key, sample_analysis_result)
    os.utime(entry, (1, 1))
    assert cache.cleanup_expired_cache() == 1
    assert not entry.exists()


@pytest.mark.parametrize("kind", ["silent", "log", "simple", "tqdm"])
def test_progress_snapshots_and_rapid_updates(kind, capsys):
    reporter = ProgressReporterFactory.create_reporter(kind)
    reporter.start_progress(100, "batch")
    reporter.set_checkpoint("start")
    reporter.add_subtask("scan", 100)
    reporter.update_subtask("scan", 20, "busy")
    reporter.increment(20, "batch")
    snapshot = reporter.get_enhanced_progress_info()
    assert snapshot["percentage"] == 20
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda _: reporter.increment(), range(80)))
    assert reporter.current == 100
    reporter.complete_subtask("scan", "done")
    reporter.finish_progress()
    reporter.finish_progress()
    info = reporter.get_enhanced_progress_info()
    assert info["eta_seconds"] == 0 and info["is_finished"]
    assert info["subtasks"][0]["status"] == "completed"
    assert snapshot["subtasks"][0]["status"] == "running"
    assert reporter.get_checkpoint_time("start") >= 0
    assert capsys.readouterr().out == ""
