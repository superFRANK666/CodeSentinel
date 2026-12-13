#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
依赖注入容器模块
实现轻量级的依赖注入,管理所有核心组件的生命周期
"""

from pathlib import Path
from typing import Any, Dict, Optional, Type

from .interfaces import (
    AnalyzerConfig,
    AppConfig,
    IAuthenticationManager,
    ICacheManager,
    ICodeAnalyzer,
    ICodePrivacyManager,
    IConfigManager,
    IErrorHandler,
    IPluginManager,
    IProgressReporter,
    IReportGenerator,
    ReportConfig,
    SecurityConfig,
    SeverityLevel,
)


class DependencyContainer:
    """依赖注入容器 - 管理所有组件的依赖关系"""

    def __init__(self):
        self._components: Dict[str, Any] = {}
        self._config: Optional[AppConfig] = None
        self._initialized = False

    def register(self, interface: Type, implementation: Any, name: str = None) -> None:
        """注册组件到容器"""
        key = name or interface.__name__
        self._components[key] = implementation

    def register_instance(self, name: str, instance: Any) -> None:
        """注册组件实例"""
        self._components[name] = instance

    def resolve(self, interface: Type, name: str = None) -> Any:
        """从容器中解析组件"""
        key = name or interface.__name__
        if key not in self._components:
            available_components = list(self._components.keys())
            available_interfaces = [comp.__class__.__name__ for comp in self._components.values()]
            raise KeyError(
                f"组件 '{key}' 未在容器中注册.\n"
                f"请求的接口: {interface.__name__}\n"
                f"可用的组件: {available_components}\n"
                f"已注册的接口类型: {available_interfaces}\n"
                f"请确保在解析前已正确注册所需组件."
            )
        return self._components[key]

    def is_registered(self, interface: Type, name: str = None) -> bool:
        """检查组件是否已注册"""
        key = name or interface.__name__
        return key in self._components

    async def initialize(self, config: Optional[AppConfig] = None) -> None:
        """初始化容器和所有组件"""
        if self._initialized:
            return

        # 加载配置
        if config is None:
            if not self.is_registered(IConfigManager):
                from ..infrastructure.config_manager import JsonConfigManager
                self.register(IConfigManager, JsonConfigManager())
            config_manager = self.resolve(IConfigManager)
            config_dict = await config_manager.load_config()
            config = self.config_from_dict(config_dict)

        self._config = self.config_from_dict(config) if isinstance(config, dict) else config

        # 初始化各组件
        await self._initialize_components()
        self._initialized = True

    @staticmethod
    def config_from_dict(config_dict: Dict[str, Any]) -> AppConfig:
        analyzer = AnalyzerConfig(**config_dict.get("analyzer", {}))
        if "max_file_size" in config_dict.get("analyzer", {}):
            if type(analyzer.max_file_size) is not int:
                raise ValueError("无效的配置项 analyzer.max_file_size")
            analyzer.max_file_size *= 1024  # 配置文件使用 KB，内部使用字节
        analyzer.severity_threshold = SeverityLevel(analyzer.severity_threshold)
        for name in ("concurrent_limit", "api_timeout", "max_retries", "cache_ttl", "max_file_size"):
            value = getattr(analyzer, name)
            if type(value) is not int or value < (0 if name in ("max_retries", "cache_ttl") else 1):
                raise ValueError(f"无效的配置项 analyzer.{name}")
        return AppConfig(analyzer, ReportConfig(**config_dict.get("report", {})),
                         SecurityConfig(**config_dict.get("security", {})))

    async def _initialize_components(self) -> None:
        """初始化各组件"""
        # 配置管理器
        if not self.is_registered(IConfigManager):
            from ..infrastructure.config_manager import JsonConfigManager

            self.register(IConfigManager, JsonConfigManager())

        config = self.get_config()
        if config.analyzer.cache_enabled and not self.is_registered(ICacheManager):
            from ..infrastructure.cache_manager import FileCacheManager

            cache = FileCacheManager(cache_dir=".codesentinel/python-cache", ttl=config.analyzer.cache_ttl)
            self.register(ICacheManager, cache)

        # 进度报告器
        if not self.is_registered(IProgressReporter):
            from ..infrastructure.progress_reporter import TqdmProgressReporter

            self.register(IProgressReporter, TqdmProgressReporter())

        # 错误处理器
        if not self.is_registered(IErrorHandler):
            from ..infrastructure.error_handler import FriendlyErrorHandler

            self.register(IErrorHandler, FriendlyErrorHandler())

        if config.security.enable_privacy_check and not self.is_registered(ICodePrivacyManager):
            from ..infrastructure.privacy_manager import RegexPrivacyManager

            self.register(ICodePrivacyManager, RegexPrivacyManager())

        # 认证管理器（可选）
        if not self.is_registered(IAuthenticationManager):
            from ..infrastructure.auth_manager import SimpleAuthManager

            self.register(IAuthenticationManager, SimpleAuthManager())

        # 插件管理器
        if not self.is_registered(IPluginManager):
            from ..infrastructure.plugin_manager import DynamicPluginManager

            plugin_manager = DynamicPluginManager()
            import os
            plugin_dir = os.getenv("CODESENTINEL_PLUGIN_DIR")
            if plugin_dir:
                plugin_manager.load_plugins(str(Path(plugin_dir).expanduser().resolve()))
                plugin_manager.initialize_plugins()
            self.register(IPluginManager, plugin_manager)

        # 分析器
        await self._initialize_analyzers()

        # 报告生成器
        await self._initialize_reporters()

    async def _initialize_analyzers(self) -> None:
        """初始化分析器"""
        # 获取AI分析器配置
        ai_enabled = self._can_use_ai_analyzer()

        # 总是注册本地分析器
        from ..application.local_analyzer import LocalCodeAnalyzer

        options = self.get_config().analyzer
        local_analyzer = LocalCodeAnalyzer(concurrent_limit=options.concurrent_limit)
        self.register(ICodeAnalyzer, local_analyzer, "local")

        if ai_enabled:
            from ..application.ai_analyzer import AICodeAnalyzer

            ai_analyzer = AICodeAnalyzer(
                model=options.ai_model, timeout=options.api_timeout,
                max_retries=options.max_retries, base_url=options.base_url,
            )
            self.register(ICodeAnalyzer, ai_analyzer, "ai")

            # 注册混合分析器（AI+本地规则）
            from ..application.hybrid_analyzer import HybridCodeAnalyzer

            hybrid_analyzer = HybridCodeAnalyzer(
                ai_analyzer=self.resolve(ICodeAnalyzer, "ai"), local_analyzer=self.resolve(ICodeAnalyzer, "local")
            )
            self.register(ICodeAnalyzer, hybrid_analyzer, "hybrid")
        else:
            # 没有AI时，将混合分析器重定向到本地分析器
            self.register(ICodeAnalyzer, local_analyzer, "hybrid")

        # 注册多语言分析器（默认仅在本地处理代码）
        from ..application.multi_language_analyzer import MultiLanguageAnalyzer

        multi_language_analyzer = MultiLanguageAnalyzer(local_analyzer)
        self.register(ICodeAnalyzer, multi_language_analyzer, "multi_language")

    def _can_use_ai_analyzer(self) -> bool:
        """检查是否可以使用AI分析器"""
        import os

        return bool(os.getenv("OPENAI_API_KEY"))

    async def _initialize_reporters(self) -> None:
        """初始化报告生成器"""
        from ..application.report_generators import (
            ConsoleReportGenerator,
            HtmlReportGenerator,
            JsonReportGenerator,
            MarkdownReportGenerator,
        )

        # 控制台报告生成器
        console_reporter = ConsoleReportGenerator()
        self.register(IReportGenerator, console_reporter, "console")

        # Markdown报告生成器
        markdown_reporter = MarkdownReportGenerator()
        self.register(IReportGenerator, markdown_reporter, "markdown")

        # JSON报告生成器
        json_reporter = JsonReportGenerator()
        self.register(IReportGenerator, json_reporter, "json")

        # HTML报告生成器
        html_reporter = HtmlReportGenerator()
        self.register(IReportGenerator, html_reporter, "html")

    def get_config(self) -> AppConfig:
        """获取应用配置"""
        if not self._config:
            raise RuntimeError("Container not initialized")
        return self._config

    def cleanup(self) -> None:
        """清理资源"""
        unique = {id(component): component for component in self._components.values()}
        for component in unique.values():
            if hasattr(component, "cleanup_plugins"):
                component.cleanup_plugins()
            if hasattr(component, "cleanup"):
                component.cleanup()
        self._components.clear()
        self._initialized = False


# 全局容器实例
container = DependencyContainer()


def get_container() -> DependencyContainer:
    """获取全局容器实例"""
    return container


def register_component(interface: Type, implementation: Any, name: str = None) -> None:
    """注册组件到全局容器"""
    container.register(interface, implementation, name)


def resolve_component(interface: Type, name: str = None) -> Any:
    """从全局容器解析组件"""
    return container.resolve(interface, name)


async def initialize_container(config: Optional[AppConfig] = None) -> None:
    """初始化全局容器"""
    await container.initialize(config)


def cleanup_container() -> None:
    """清理全局容器"""
    container.cleanup()
