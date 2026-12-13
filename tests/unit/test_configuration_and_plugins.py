"""Integration boundaries for settings, extensions and diagnostics."""

from unittest.mock import Mock

import pytest

from src.core.container import DependencyContainer
from src.core.interfaces import IPluginManager
from src.infrastructure.config_manager import ConfigManagerFactory
from src.infrastructure.error_handler import create_error_handler
from src.infrastructure.plugin_manager import PluginFactory
from src.infrastructure.privacy_manager import RegexPrivacyManager


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["json", "yaml"])
async def test_config_roundtrip_and_priority(tmp_path, monkeypatch, kind):
    manager = ConfigManagerFactory.create_config_manager(kind, str(tmp_path / "new"))
    assert manager.get("unavailable", "default") == "default"
    defaults = await manager.load_config()
    assert manager.validate_config(defaults)
    assert not manager.validate_config({})
    assert not manager.validate_config(dict(defaults, analyzer={"concurrent_limit": 0}))
    assert not manager.validate_config(dict(defaults, analyzer={"max_file_size": 0}))
    manager.set("analyzer.max_retries", 2)
    manager.set("extension.label", "中文")
    await manager.save_config(defaults, str(manager.user_config_file))
    monkeypatch.setenv("REQUEST_TIMEOUT", "12")
    monkeypatch.setenv("MAX_RETRIES", "0")
    monkeypatch.setenv("OPENAI_MODEL", "example")
    monkeypatch.setenv("OPENAI_API_BASE", "http://127.0.0.1:1")
    settings = await manager.load_config()
    assert manager.get("extension.label") == "中文"
    assert manager.get("extension.missing", 42) == 42
    options = DependencyContainer.config_from_dict(settings).analyzer
    assert options.max_retries == 0 and options.api_timeout == 12
    assert options.ai_model == "example" and options.max_file_size == 1024**2
    manager.user_config_file.write_text("[]")
    with pytest.raises(ValueError):
        await manager.load_config()
    with pytest.raises(FileNotFoundError):
        await manager.load_config(str(tmp_path / "unknown"))


def test_plugin_registration_and_dispatch(tmp_path, capsys):
    manager = PluginFactory.create_plugin_manager()
    detector, reporter = PluginFactory.create_example_plugins()
    for plugin in (detector, reporter):
        manager.register_plugin(plugin)
    with pytest.raises(ValueError):
        manager.register_plugin(reporter)
    assert manager.initialize_plugins()
    assert len(manager.list_plugins()) == 2
    assert manager.get_detector_plugins() == [detector]
    assert manager.get_reporter_plugins() == [reporter]
    assert not manager.get_analyzer_plugins()
    name = detector.metadata.name
    assert manager.disable_plugin(name) and not manager.get_detector_plugins()
    assert manager.get_plugin_info(name)["enabled"] is False
    assert manager.enable_plugin(name) and not manager.enable_plugin("missing")
    assert not manager.disable_plugin("missing") and manager.get_plugin_info("missing") is None
    assert manager.get_plugin_statistics()["enabled_plugins"] == 2
    output = tmp_path / "report.md"
    reporter.generate_report({"total_vulnerabilities": 7}, str(output))
    reporter.generate_report({"total_vulnerabilities": 7})
    assert "7" in output.read_text(encoding="utf-8") and "7" in capsys.readouterr().out
    reporter.initialize = Mock(return_value=False)
    manager.initialize_plugins()
    assert not manager.get_reporter_plugins()
    manager.cleanup_plugins()


@pytest.mark.asyncio
async def test_trusted_plugin_loaded_once_and_cleaned_up(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("CODESENTINEL_PLUGIN_DIR", str(tmp_path))
    (tmp_path / "plugin_example.py").write_text("""
from pathlib import Path
from src.infrastructure.plugin_manager import BasePlugin, PluginMetadata
def record(event):
    with Path("events").open("a") as stream:
        stream.write(event)
record("load ")
class Example(BasePlugin):
    def get_metadata(self):
        return PluginMetadata("demo", "1", "demo")
    def initialize(self):
        record("init ")
        return True
    def cleanup(self):
        record("close")
""")
    (tmp_path / "bad.py").write_text("raise ValueError('fixture')")
    (tmp_path / "empty.py").touch()
    container = DependencyContainer()
    try:
        await container.initialize()
        await container.initialize()
        manager = container.resolve(IPluginManager)
        assert [item["name"] for item in manager.list_plugins()] == ["demo"]
    finally:
        container.cleanup()
    assert (tmp_path / "events").read_text() == "load init close"


@pytest.mark.parametrize("phase", ["file_reading", "ai_analysis", "report_generation"])
def test_contextual_error_guidance(phase):
    handler = create_error_handler("contextual")
    context = {"analysis_phase": phase, "error_frequency": 5, "file_type": "py"}
    error = handler.handle_error(TimeoutError("offline"), context)
    assert error["error_type"] == "TimeoutError"
    assert "technical_details" not in error and len(error["contextual_suggestions"]) >= 4
    assert handler.get_error_statistics()["total_error_types"] > 0
    handler.add_custom_error_handler("TimeoutError", "offline", ["retry"])
    assert handler.get_error_suggestions("TimeoutError") == ["retry"]
    assert handler.handle_error(TimeoutError(), {"debug_mode": True})["friendly_message"] == "offline"


def test_privacy_strength_and_multiline_redaction():
    manager = RegexPrivacyManager()
    manager.add_custom_pattern("internal", "project-code", "[private]")
    text = "project-code\n-----BEGIN PRIVATE KEY-----\nplaceholder==\n-----END PRIVATE KEY-----\n"
    assert manager.is_sensitive_content(text)
    assert manager.sanitize_code(text, "none") == text
    for level in ("basic", "full"):
        value = manager.sanitize_code(text, level)
        assert "project-code" not in value and "placeholder" not in value
        assert value.count("\n") == text.count("\n")
    assert manager.remove_pattern("internal") and not manager.remove_pattern("internal")
    assert manager.get_privacy_level("x = 1") == "none"
    assert manager.create_privacy_report("")["original_summary"]["risk_assessment"] == "low"
    for count, expected in [(4, "medium"), (12, "high")]:
        report = manager.create_privacy_report("name@example.com\n" * count)
        assert report["original_summary"]["risk_assessment"] == expected
        assert "name@example.com" not in report["sanitized_results"]["full"]["sanitized_content_preview"]
    with pytest.raises(ValueError):
        manager.add_custom_pattern("bad", "[", "bad")


@pytest.mark.asyncio
async def test_application_key_revocation_and_failed_login_reset():
    from src.infrastructure.auth_manager import SimpleAuthManager

    manager = SimpleAuthManager()
    key = "local-test-123"
    assert not await manager.authenticate(key)
    manager.add_api_key(key, {"permissions": ["read"], "rate_limit": 5})
    assert await manager.authenticate(key)
    assert manager.get_rate_limit() == 5 and manager.check_permission("read")
    manager.get_user_info()["permissions"].append("edit")
    assert not manager.check_permission("edit")
    assert not await manager.authenticate("unknown-test-123")
    assert not manager.check_permission("read")
    assert await manager.authenticate(key)
    assert manager.remove_api_key(key)
    assert manager.get_user_info() is None and not manager.is_authenticated()
    assert not manager.remove_api_key(key)
