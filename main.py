#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AI代码安全审计CLI工具 - 增强版主程序
集成依赖注入、配置管理、缓存、进度显示等高级功能
"""

import asyncio
import argparse
import logging
import sys
import os
from pathlib import Path
from typing import List, Optional, Dict, Any

import hashlib
import time
from contextlib import redirect_stdout

from src.core.container import get_container, initialize_container, cleanup_container
from src.core.interfaces import (
    ICodeAnalyzer, IConfigManager, ICacheManager,
    IProgressReporter, IErrorHandler, SeverityLevel, AppConfig, AnalysisResult
)
from src.infrastructure.progress_reporter import ProgressReporterFactory
from src.infrastructure.report_output import report_target
from src.application.report_generators import ReportGeneratorFactory
from src.presentation.terminal import TerminalMenu
from src.version import VERSION

logger = logging.getLogger(__name__)


def positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("必须是正整数")
    return number


class SecurityAuditCLI(TerminalMenu):
    """增强版安全审计CLI工具"""

    def __init__(self):
        self.container = get_container()
        self.config_manager: Optional[IConfigManager] = None
        self.cache_manager: Optional[ICacheManager] = None
        self.progress_reporter: Optional[IProgressReporter] = None
        self.error_handler: Optional[IErrorHandler] = None
        self.app_config: Optional[AppConfig] = None

    async def initialize(self, config_path: Optional[str] = None, workers: Optional[int] = None) -> bool:
        """初始化应用程序"""
        try:
            logger.info("正在初始化安全审计工具...")

            # 加载配置
            await self._load_configuration(config_path)
            if workers is not None:
                self.app_config.analyzer.concurrent_limit = workers

            # 初始化依赖注入容器
            await initialize_container(self.app_config)

            # 获取组件实例
            self.config_manager = self.container.resolve(IConfigManager)
            if self.container.is_registered(ICacheManager):
                self.cache_manager = self.container.resolve(ICacheManager)
            self.error_handler = self.container.resolve(IErrorHandler)

            logger.info("✅ 应用程序初始化成功")
            return True

        except Exception as e:
            logger.error(f"❌ 应用程序初始化失败: {e}")
            if self.error_handler:
                error_info = self.error_handler.handle_error(e, {"phase": "initialization"})
                with redirect_stdout(sys.stderr):
                    self._display_error_info(error_info)
            return False

    async def _load_configuration(self, config_path: Optional[str] = None) -> None:
        """加载配置"""
        try:
            # 创建配置管理器
            if not self.container.is_registered(IConfigManager):
                from src.infrastructure.config_manager import ConfigManagerFactory
                kind = "yaml" if config_path and Path(config_path).suffix.lower() in {".yaml", ".yml"} else "json"
                self.container.register(IConfigManager, ConfigManagerFactory.create_config_manager(kind))
            self.config_manager = self.container.resolve(IConfigManager)

            # 加载配置
            config_dict = await self.config_manager.load_config(config_path)
            self.app_config = self.container.config_from_dict(config_dict)

            logger.info(f"配置加载成功: {config_path or '默认配置'}")

        except Exception as e:
            raise ValueError(f"配置加载失败: {e}") from e

    def _create_argument_parser(self) -> argparse.ArgumentParser:
        """创建参数解析器"""
        parser = argparse.ArgumentParser(
            description=f"CodeSentinel {VERSION} · 代码安全分析",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
示例用法:
  %(prog)s script.py                          # 分析单个Python文件
  %(prog)s app.js                             # 分析单个JavaScript文件
  %(prog)s src/                              # 分析整个目录（支持多语言）
  %(prog)s app.py --format markdown --output report.md         # 导出Markdown报告
  %(prog)s *.js --format json --output result.json  # 导出JSON报告
  %(prog)s code/ --config custom.json        # 使用自定义配置
  %(prog)s test.py --analyzer local          # 使用本地分析器
  %(prog)s --gui                             # 桌面工作台
  %(prog)s src/ --progress --verbose         # 显示进度和详细信息
  %(prog)s src/ -f snapshot -o reports/before.json  # 保存精简快照
  %(prog)s compare before.json after.json -f html -o changes.html
  %(prog)s compare --help                    # 离线对比与 CI 门槛
            """
        )

        # 位置参数 - 文件或目录路径
        parser.add_argument(
            'paths',
            nargs='*',  # 允许零个或多个参数，零个时进入交互模式
            help='要分析的文件或目录路径（支持Python和JavaScript）'
        )

        parser.add_argument("--save-snapshot", type=Path, help="同时保存精简快照至新文件")
        # 基本选项
        parser.add_argument(
            '-o', '--output',
            type=str,
            help='输出报告文件路径'
        )

        parser.add_argument(
            '-f', '--format',
            choices=ReportGeneratorFactory.get_supported_formats(),
            default='console',
            help='输出格式（默认：console）'
        )

        parser.add_argument(
            '--analyzer',
            choices=['local', 'ai', 'hybrid', 'multi_language'],
            default='multi_language',
            help='分析器类型（默认：multi_language）'
        )

        parser.add_argument(
            '--severity',
            choices=['low', 'medium', 'high', 'critical', 'all'],
            default=None,
            help='最低漏洞严重程度（默认：all）'
        )

        # 高级选项
        parser.add_argument(
            '--config',
            type=str,
            help='配置文件路径'
        )

        parser.add_argument(
            '--max-file-size',
            type=positive_int,
            default=None,
            help='最大文件大小限制（KB，默认：1024）'
        )

        parser.add_argument(
            '--exclude',
            nargs='*',  # 允许零个或多个参数，零个时进入交互模式
            default=[],
            help='排除的文件或目录模式（如：test_*.py, __pycache__）'
        )

        parser.add_argument(
            '--include',
            nargs='*',  # 允许零个或多个参数，零个时进入交互模式
            default=['*.py', '*.pyi', '*.pyw', '*.js', '*.jsx', '*.mjs', '*.cjs', '*.ts', '*.tsx'],
            help='包含的文件模式（如：*.py, *.js, *.jsx等）'
        )

        # 缓存选项
        parser.add_argument(
            '--no-cache',
            action='store_true',
            help='禁用缓存机制'
        )

        parser.add_argument(
            '--clear-cache',
            action='store_true',
            help='清除缓存后退出'
        )

        # 并发选项
        parser.add_argument(
            '--workers',
            type=positive_int,
            default=None,
            help='并发工作线程数（默认：自动）'
        )

        # 显示选项
        parser.add_argument(
            '--progress',
            action='store_true',
            help='显示进度条'
        )

        parser.add_argument(
            '--verbose', '-v',
            action='store_true',
            help='显示详细输出'
        )

        parser.add_argument(
            '--quiet', '-q',
            action='store_true',
            help='静默模式，只显示错误'
        )

        # 隐私选项
        parser.add_argument(
            '--privacy-mode',
            choices=['none', 'basic', 'full'],
            default='basic',
            help='隐私模式（默认：basic）'
        )

        # 其他选项
        parser.add_argument(
            '--version',
            action='version',
            version=f'%(prog)s {VERSION}'
        )

        return parser

    async def run_analysis(self, args: argparse.Namespace) -> bool:
        """运行安全分析"""
        try:
            logger.info("🚀 开始安全分析...")

            # 检查是否需要清除缓存
            if args.clear_cache:
                await self._clear_cache()
                return True

            if args.analyzer in ("ai", "hybrid") and not self.container.is_registered(ICodeAnalyzer, "ai"):
                if args.analyzer == "ai":
                    logger.error("AI 分析需要 OPENAI_API_KEY")
                    return False
                logger.warning("未配置 OPENAI_API_KEY，降级为本地分析")
                args.analyzer = "local"
            # 设置进度报告器
            if args.progress and not args.quiet:
                self.progress_reporter = ProgressReporterFactory.create_reporter("tqdm")
            else:
                self.progress_reporter = ProgressReporterFactory.create_reporter("silent")

            # 收集文件
            files = await self._collect_files(args)
            if not files:
                logger.warning("⚠️  未找到需要分析的文件")
                return False

            # 设置并发限制
            concurrent_limit = args.workers or self.app_config.analyzer.concurrent_limit

            # 运行分析
            results = await self._analyze_files(
                files, args, concurrent_limit
            )

            if not self.app_config.report.include_code_snippets:
                for result in results["file_results"]:
                    for finding in result.vulnerabilities:
                        finding.code_snippet = ""
            # 生成报告
            if args.save_snapshot:
                snapshot = args.save_snapshot
                if snapshot.exists() or snapshot.is_symlink() or (
                    args.output and snapshot.resolve() == Path(args.output).resolve()
                ):
                    raise ValueError("快照必须使用独立的新文件名")
            await self._generate_reports(results, args)
            if args.save_snapshot:
                extra = argparse.Namespace(format="snapshot", output=args.save_snapshot)
                await self._generate_reports(results, extra)

            failed = results["scan_summary"]["failed_files"]
            if failed:
                logger.error("扫描不完整，%d 个文件未完成，请查看报告", failed)
                return False
            logger.info("✅ 安全分析完成")
            return True

        except Exception as e:
            logger.error(f"❌ 安全分析失败: {e}")
            if self.error_handler:
                context = {
                    "phase": "analysis",
                    "args": vars(args),
                    "debug_mode": args.verbose
                }
                error_info = self.error_handler.handle_error(e, context)
                with redirect_stdout(sys.stderr):
                    self._display_error_info(error_info)
            return False

    async def _collect_files(self, args: argparse.Namespace) -> List[Path]:
        """收集需要分析的文件"""
        files = {}
        excludes = list(self.app_config.security.blocked_patterns) + args.exclude
        includes = args.include or ["*"]
        limit = args.max_file_size * 1024 if args.max_file_size else self.app_config.analyzer.max_file_size

        def excluded(path):
            return any(self._match_pattern(path, pattern) for pattern in excludes)

        def add(path):
            if path.is_symlink() or excluded(path) or not path.is_file():
                return
            if not any(self._match_pattern(path, pattern) for pattern in includes):
                return
            if path.stat().st_size > limit:
                logger.warning("文件超过大小限制，跳过 %s", path)
                return
            files.setdefault(path.resolve(), path)

        def walk_error(error):
            raise error

        for name in args.paths:
            root = Path(name)
            if not root.exists():
                raise FileNotFoundError(f"路径不存在: {root}")
            if root.is_file():
                add(root)
            elif not root.is_symlink() and not excluded(root):
                for directory, dirs, names in os.walk(root, onerror=walk_error):
                    parent = Path(directory)
                    dirs[:] = [d for d in dirs if d not in {".git", ".venv", "node_modules"}
                               and not excluded(parent / d)]
                    for filename in names:
                        add(parent / filename)
        return sorted(files.values(), key=lambda path: path.as_posix())

    @staticmethod
    def _match_pattern(path: Path, pattern: str) -> bool:
        import fnmatch
        pattern = pattern.replace("\\", "/").rstrip("/").lower()
        text = path.as_posix() if "/" in pattern else path.name
        return fnmatch.fnmatchcase(text.lower(), pattern)

    async def _analyze_files(self, files: List[Path], args: argparse.Namespace,
                             concurrent_limit: int) -> Dict[str, Any]:
        """固定数量的协程共享迭代器，按输入顺序保存结果。"""
        started = time.perf_counter()
        engine = "multi_language" if args.analyzer == "local" else args.analyzer
        analyzer = self.container.resolve(ICodeAnalyzer, engine)
        severity = (self._parse_severity_level(args.severity) if args.severity
                    else self.app_config.analyzer.severity_threshold)
        if args.analyzer in ("ai", "hybrid") and self.container.is_registered(ICodeAnalyzer, "ai"):
            self.container.resolve(ICodeAnalyzer, "ai").privacy_mode = args.privacy_mode
        cache = None if args.no_cache else self.cache_manager
        # 缓存和检测共用工作线程，避免默认执行器突破 --workers 限制。
        pool = (self.container.resolve(ICodeAnalyzer, "local").executor
                if cache and engine == "multi_language" else None)
        loop = asyncio.get_running_loop()

        def read_cache(path):
            key = self._cache_key(path, engine, severity)
            return key, cache.get_cached_result(key)

        results = [None] * len(files)
        pending = iter(enumerate(files))
        hits = 0
        if self.progress_reporter:
            self.progress_reporter.start_progress(len(files), "代码安全分析")

        async def worker():
            nonlocal hits
            for index, path in pending:
                try:
                    # 只复用本地 Python 结果，避免外部服务或工具版本变化造成误命中。
                    key = None
                    if pool and path.suffix.lower() in (".py", ".pyi", ".pyw"):
                        key, cached = await loop.run_in_executor(pool, read_cache, path)
                        if cached and cached.analysis_status == "completed" and cached.file_path == str(path):
                            results[index] = cached
                            hits += 1
                            continue
                    result = await analyzer.analyze_file(path, severity)
                    results[index] = result
                    if key and result.analysis_status == "completed":
                        await loop.run_in_executor(pool, cache.cache_result, key, result)
                except Exception as exc:
                    logger.error("文件分析失败 %s: %s", path, exc)
                    results[index] = AnalysisResult(str(path), 0, "error", [], 0, [str(exc)], 0)
                finally:
                    if self.progress_reporter:
                        self.progress_reporter.increment(1, path.name)

        try:
            await asyncio.gather(*(worker() for _ in range(min(concurrent_limit, len(files)))))
        finally:
            if self.progress_reporter:
                self.progress_reporter.finish_progress()
        report = self._build_analysis_results(results, files, args)
        report["scan_summary"].update(
            scan_time=round(time.perf_counter() - started, 6), cache_hits=hits,
            minimum_severity=severity.value,
        )
        if args.format in ("snapshot", "json") or args.save_snapshot:
            root = Path.cwd()
            if len(args.paths) == 1:
                target = Path(args.paths[0]).resolve()
                if not target.is_relative_to(root):
                    root = target if target.is_dir() else target.parent
            report["scan_summary"]["project_root"] = root
        return report

    @staticmethod
    def _cache_key(path, engine, severity):
        digest = hashlib.sha256(repr(("local-v3", path.resolve(), engine, severity.value)).encode())
        with path.open("rb") as source:
            while chunk := source.read(65536):
                digest.update(chunk)
        return digest.hexdigest()

    def _parse_severity_level(self, severity_str: str) -> SeverityLevel:
        """解析严重度级别"""
        severity_map = {
            'critical': SeverityLevel.CRITICAL,
            'high': SeverityLevel.HIGH,
            'medium': SeverityLevel.MEDIUM,
            'low': SeverityLevel.LOW,
            'all': SeverityLevel.LOW
        }
        return severity_map.get(severity_str, SeverityLevel.LOW)

    def _build_analysis_results(self, results: List[AnalysisResult],
                              files: List[Path], args: argparse.Namespace) -> Dict[str, Any]:
        """构建分析结果"""
        total_vulnerabilities = sum(len(r.vulnerabilities) for r in results)
        files_with_issues = sum(1 for r in results if r.vulnerabilities)

        # 统计各严重度数量
        severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
        for result in results:
            for vuln in result.vulnerabilities:
                severity = vuln.severity.value
                if severity in severity_counts:
                    severity_counts[severity] += 1

        return {
            'scan_summary': {
                'total_files': len(files),
                'failed_files': sum(r.analysis_status != 'completed' for r in results),
                'total_vulnerabilities': total_vulnerabilities,
                'severity_counts': severity_counts,
                'files_with_issues': files_with_issues,
                'analysis_engine': args.analyzer
            },
            'file_results': results
        }

    async def _generate_reports(self, results: Dict[str, Any], args: argparse.Namespace) -> None:
        """生成报告"""
        generator = ReportGeneratorFactory.create_report_generator(args.format)
        if not args.output:
            generator.generate_report(results)
            return
        target = Path(args.output)
        inputs = (Path(item.file_path) for item in results["file_results"])
        with report_target(target, inputs) as temporary:
            if args.format == "console":
                with temporary.open("w", encoding="utf-8") as stream, redirect_stdout(stream):
                    generator.generate_report(results)
            else:
                generator.generate_report(results, str(temporary))
        logger.info("报告已保存到 %s", target)

    async def _clear_cache(self) -> None:
        if self.cache_manager:
            self.cache_manager.clear_cache()
            logger.info("缓存清除完成")
        else:
            logger.warning("缓存未启用")

    def _display_error_info(self, error_info: Dict[str, Any]) -> None:
        """显示错误信息"""
        print(f"\n❌ 错误类型: {error_info['error_type']}")
        print(f"❌ 错误信息: {error_info['error_message']}")
        print(f"ℹ️  友好提示: {error_info['friendly_message']}")
        print(f"🆔 错误ID: {error_info['error_id']}")

        if error_info['suggestions']:
            print("\n💡 解决建议:")
            for i, suggestion in enumerate(error_info['suggestions'], 1):
                print(f"   {i}. {suggestion}")

        if error_info.get('technical_details') and error_info['context'].get('debug_mode'):
            print("\n🔧 技术详情:")
            print(error_info['technical_details']['traceback'])

    async def cleanup(self) -> None:
        """清理资源"""
        try:
            logger.info("正在清理资源...")
            if self.container.is_registered(ICodeAnalyzer, "ai"):
                client = self.container.resolve(ICodeAnalyzer, "ai").client
                if client:
                    await client.close()
        except Exception as e:
            logger.error(f"关闭 AI 客户端失败: {e}")
        finally:
            cleanup_container()


async def run_cli() -> int:
    cli = SecurityAuditCLI()
    parser = cli._create_argument_parser()
    args = parser.parse_args()
    logging.basicConfig(level=logging.ERROR if args.quiet else logging.DEBUG if args.verbose else logging.INFO,
                        format="%(levelname)s %(message)s", stream=sys.stderr)
    interactive = not args.paths and not args.clear_cache
    if interactive and not sys.stdin.isatty():
        parser.error("请指定文件或目录")
    try:
        if not await cli.initialize(args.config, args.workers):
            return 1
        if interactive:
            return 0 if await cli.show_interactive_mode() else 1
        return 0 if await cli.run_analysis(args) else 1
    finally:
        await cli.cleanup()


def explorer_launch() -> bool:
    """PyInstaller one-file adds a bootloader between Explorer and Python."""
    if sys.platform != "win32" or not getattr(sys, "frozen", False):
        return False
    import psutil
    try:
        parent = psutil.Process().parent()
        if parent and parent.exe() == sys.executable:
            parent = parent.parent()
        return bool(parent and parent.name().lower() == "explorer.exe")
    except psutil.Error:
        return False


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        if sys.argv[1:] == ["--gui"] or (len(sys.argv) == 1 and explorer_launch()):
            try:
                from src.presentation.desktop import launch
            except ImportError as exc:
                print(f"桌面界面需要安装 Tk。{exc}", file=sys.stderr)
                return 1
            return launch()
        if sys.argv[1:2] == ["compare"]:
            from src.application.review.cli import compare_cli
            return compare_cli(sys.argv[2:])
        try:
            from dotenv import load_dotenv
        except ImportError:
            pass
        else:
            load_dotenv(Path.cwd() / ".env")
        return asyncio.run(run_cli())
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
