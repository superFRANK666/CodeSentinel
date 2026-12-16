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
logger = logging.getLogger(__name__)


def positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("必须是正整数")
    return number


class SecurityAuditCLI:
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
            description="AI代码安全审计CLI工具 v2.1.1-rc.1 - 智能检测代码安全漏洞",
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
  %(prog)s src/ --analyzer multi_language    # 使用多语言分析器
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
            version='%(prog)s 2.1.1-rc.1'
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
            await self._generate_reports(results, args)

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
            key = self._cache_key(path, args.analyzer, severity)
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
        if args.format in ("snapshot", "json"):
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

    async def show_interactive_mode(self) -> bool:
        """显示交互式界面"""
        try:
            print("\nCodeSentinel 2.1.1-rc.1 · 代码安全审计")
            print("默认在本地分析，选择 AI 或混合模式可能会发送代码。")
            while True:
                print("\n" + "="*60)
                print("🎯 CodeSentinel 操作菜单")
                print("="*60)
                print("1. 📁 分析代码文件或目录")
                print("2. 📖 显示详细帮助信息")
                print("3. ⚙️  配置设置")
                print("4. 📊 查看配置状态")
                print("5. ❓ 使用示例")
                print("6. 📌 保存本地扫描快照")
                print("7. 📊 对比两次扫描报告")
                print("0. 🚪 退出程序")
                print("="*60)

                try:
                    choice = input("\n请选择操作 (0-7): ").strip()

                    if choice == "0":
                        print("\n👋 感谢使用 CodeSentinel！")
                        return True

                    elif choice == "1":
                        await self._interactive_analysis()

                    elif choice == "2":
                        await self._show_help_menu()

                    elif choice == "3":
                        await self._show_config_menu()

                    elif choice == "4":
                        await self._show_config_status()

                    elif choice == "5":
                        await self._show_examples()

                    elif choice == "6":
                        await self._interactive_snapshot()

                    elif choice == "7":
                        self._interactive_review()

                    else:
                        print("\n❌ 无效选择，请输入 0-7 之间的数字")

                except KeyboardInterrupt:
                    print("\n\n👋 用户中断，退出程序")
                    return True
                except EOFError:
                    print("\n\n👋 输入结束，退出程序")
                    return True

        except Exception as e:
            print(f"\n❌ 交互式界面错误: {e}")
            return False

    @staticmethod
    def _prompt_path(prompt: str, suffix: str = "") -> Optional[Path]:
        value = input(prompt).strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if not value:
            return None
        path = Path(value).expanduser()
        if suffix:
            if not path.suffix:
                path = path.with_suffix(suffix)
            if path.exists() or path.is_symlink():
                print("文件已存在，请使用新的输出文件名。")
                return None
        return path

    async def _interactive_snapshot(self) -> None:
        print("\n本地扫描，不使用缓存。快照保留相对路径、规则和匹配摘要。留空返回菜单。")
        try:
            source = self._prompt_path("要扫描的文件或目录 > ")
            if not source:
                return
            target = self._prompt_path("新快照文件 (.json) > ", ".json")
            if not target:
                return
            args = self._create_argument_parser().parse_args(
                ["-f", "snapshot", "--no-cache", f"--output={target}", "--", str(source)]
            )
            if await self.run_analysis(args):
                print(f"已保存快照 {target}")
            elif target.is_file():
                print(f"扫描不完整，已保留部分结果 {target}")
            else:
                print("未生成快照，请检查输入路径和设置。")
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"无法生成快照。{exc}")

    def _interactive_review(self) -> None:
        from src.application.review.diff import compare
        from src.application.review.inputs import read_report
        from src.application.review.render import render

        print("\n选择两次扫描的 JSON 或精简快照。留空返回菜单。")
        try:
            before = self._prompt_path("上次报告 > ")
            if not before:
                return
            after = self._prompt_path("本次报告 > ")
            if not after:
                return
            review = compare(read_report(before), read_report(after))
            summary = review["summary"]
            print(f"上次 {summary['before']} 项 → 本次 {summary['after']} 项，"
                  f"新增 {summary['new']} 项，级别上升 {summary['escalated']} 项。")
            if not review["coverage"]["complete"]:
                print("对比受限，请查看报告中的覆盖说明。")
            target = self._prompt_path("另存为 HTML 文件，留空跳过 > ", ".html")
            if target:
                with report_target(target, [before, after]) as temporary:
                    temporary.write_text(render(review, "html"), encoding="utf-8")
                print(f"已保存对比报告 {target}")
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"无法对比报告。{exc}")

    async def _interactive_analysis(self):
        """交互式分析界面"""
        print("\n🔍 代码安全分析")
        print("-" * 30)

        while True:
            try:
                path_input = input("请输入要分析的文件或目录路径 (输入 'back' 返回主菜单): ").strip()

                if path_input.lower() == 'back':
                    return

                if not path_input:
                    print("❌ 请输入有效路径")
                    continue

                # 检查路径是否存在
                if not os.path.exists(path_input):
                    print(f"❌ 路径不存在: {path_input}")
                    continue

                # 分析选项
                print(f"\n🎯 分析选项 - 路径: {path_input}")
                print("1. 快速分析 (多语言，本地运行)")
                print("2. AI 深度分析 (需要 API 密钥)")
                print("3. 混合分析 (可能向 AI 发送代码)")
                print("4. 自定义分析")
                print("0. 返回")

                analysis_choice = input("选择分析方式 (0-4): ").strip()

                if analysis_choice not in {"1", "2", "3", "4"}:
                    continue

                # 设置分析参数
                args = self._create_analysis_args(path_input, analysis_choice)

                if args:
                    print(f"\n🚀 开始分析: {path_input}")
                    success = await self.run_analysis(args)

                    if success:
                        print("\n✅ 分析完成！")
                    else:
                        print("\n❌ 分析失败")

                    input("\n按回车键继续...")

            except KeyboardInterrupt:
                return
            except EOFError:
                return

    def _create_analysis_args(self, path: str, analysis_choice: str):
        """创建分析参数"""
        try:
            args = self._create_argument_parser().parse_args(["--", path])

            # 根据选择设置分析器
            if analysis_choice == "1":
                args.analyzer = "multi_language"
                args.progress = True
            elif analysis_choice == "2":
                args.analyzer = "ai"
                args.progress = True
            elif analysis_choice == "3":
                args.analyzer = "hybrid"
                args.progress = True
            elif analysis_choice == "4":
                # 自定义选项
                print("\n⚙️ 自定义分析选项")
                print("1. 本地分析器 (无需API)")
                print("2. AI分析器 (需要OpenAI API)")
                print("3. 混合分析器")

                analyzer_choice = input("选择分析器 (1-3): ").strip()

                if analyzer_choice == "1":
                    args.analyzer = "local"
                elif analyzer_choice == "2":
                    args.analyzer = "ai"
                elif analyzer_choice == "3":
                    args.analyzer = "hybrid"
                else:
                    print("使用默认: 混合分析器")
                    args.analyzer = "hybrid"

                args.progress = input("显示进度条? (y/n): ").strip().lower() == 'y'

            return args

        except Exception as e:
            print(f"❌ 参数创建失败: {e}")
            return None

    async def _show_help_menu(self):
        """显示帮助菜单"""
        print("\n📖 CodeSentinel 帮助信息")
        print("-" * 40)

        help_text = """
🎯 基本用法:
  CodeSentinel.exe <文件/目录> [选项]

📋 常用选项:
  --analyzer local     使用本地分析器 (无需API)
  --analyzer ai        使用AI分析器 (需要OpenAI API)
  --analyzer hybrid    混合分析器 (推荐)
  --severity high      只显示高危漏洞
  --progress          显示进度条
  --verbose           显示详细输出
  --output FILE       指定输出文件
  --format FORMAT     输出格式 (console, html, json, markdown, xml, snapshot)
  compare A B         离线对比两份报告或快照，用 compare --help 查看参数

💡 使用示例:
  分析单个文件:        script.py
  分析整个项目:        src/
  生成HTML报告:        . --output report.html --format html
  只显示高危漏洞:      . --severity high
  使用本地分析器:      . --analyzer local

🔧 配置文件:
  环境变量配置: .env
  配置说明请参考文档
        """

        print(help_text)
        input("\n按回车键返回主菜单...")

    async def _show_config_menu(self):
        """显示配置菜单"""
        print("\n⚙️ 配置设置")
        print("-" * 30)
        print("使用 --config 指定 JSON 或 YAML 配置，默认读取 config/config.json 或 config/default.json。")
        print("analyzer.concurrent_limit 控制并发数，analyzer.cache_enabled 控制缓存。")
        print("通过环境变量或 .env 设置 OPENAI_API_KEY、OPENAI_MODEL、REQUEST_TIMEOUT 和 MAX_RETRIES。")
        input("\n按回车键返回主菜单...")

    async def _show_config_status(self):
        """只显示状态，避免把环境变量中的凭据输出到终端。"""
        print("\n配置状态")
        print("OpenAI API 密钥", "已配置" if os.getenv("OPENAI_API_KEY") else "未配置")
        print("默认分析器  multi_language（本地）")
        print("缓存", "已启用" if self.cache_manager else "未启用")
        print("并发上限", self.app_config.analyzer.concurrent_limit)
        print("Python", sys.version.split()[0])
        print("工作目录", os.getcwd())
        input("\n按回车键返回主菜单...")

    async def _show_examples(self):
        """显示使用示例"""
        print("\n💡 使用示例")
        print("-" * 25)

        examples = """
🔸 基础示例:
  CodeSentinel.exe app.py                          # 分析单个Python文件
  CodeSentinel.exe src/                           # 分析整个源码目录
  CodeSentinel.exe . --analyzer local             # 使用本地分析器

🔸 生成报告:
  CodeSentinel.exe . --format html --output report.html        # 生成HTML报告
  CodeSentinel.exe . --format json --output result.json  # JSON报告
  CodeSentinel.exe . --format xml --output security.xml      # XML报告
  CodeSentinel.exe . -f snapshot -o today.json               # 精简快照
  CodeSentinel.exe compare last.json today.json -f html -o changes.html

🔸 高级选项:
  CodeSentinel.exe . --severity high --progress  # 只显示高危漏洞+进度
  CodeSentinel.exe . --analyzer hybrid --verbose  # 混合分析+详细输出
  CodeSentinel.exe . --exclude "test_*" --workers 4  # 排除测试文件+4线程

🔸 JavaScript分析:
  CodeSentinel.exe app.js --format console       # 分析JS文件
  CodeSentinel.exe app.jsx              # 分析React组件

🔸 隐私模式:
  CodeSentinel.exe . --privacy-mode full         # 最高隐私保护
  CodeSentinel.exe . --privacy-mode none          # 无隐私保护
        """

        print(examples)
        input("\n按回车键返回主菜单...")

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


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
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
