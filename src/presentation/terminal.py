"""Interactive front end, using the same parser and scanner as the CLI."""

import os
import sys
from pathlib import Path
from typing import Optional

from src.infrastructure.report_output import report_target
from src.version import VERSION


class TerminalMenu:
    async def show_interactive_mode(self) -> bool:
        """显示交互式界面"""
        try:
            print(f"\nCodeSentinel {VERSION} · 代码安全审计")
            print("默认在本地分析，选择 AI 或混合模式可能会发送代码。")
            while True:
                print("\n" + "="*60)
                print("🎯 CodeSentinel 操作菜单")
                print("="*60)
                print("1. 开始扫描")
                print("2. 报告中心 · 保存快照与对比")
                print("3. 设置与诊断")
                print("4. 帮助与示例")
                print("0. 退出")
                print("="*60)

                try:
                    choice = input("\n请选择操作 (0-4): ").strip()

                    if choice == "0":
                        print("\n👋 感谢使用 CodeSentinel！")
                        return True

                    elif choice == "1":
                        await self._interactive_analysis()

                    elif choice == "2":
                        action = input("1 保存本地快照   2 对比报告   回车返回 > ").strip()
                        if action == "1":
                            await self._interactive_snapshot()
                        elif action == "2":
                            self._interactive_review()

                    elif choice == "3":
                        await self._show_config_status()

                    elif choice in ("4", "5"):
                        self._create_argument_parser().print_help()
                        input("按回车键返回主菜单...")

                    elif choice == "6":
                        await self._interactive_snapshot()

                    elif choice == "7":
                        self._interactive_review()

                    else:
                        print("\n❌ 无效选择，请输入 0-4 之间的数字")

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
                print("4. 高级选项（并发数与进度）")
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
                mode = input("本地 1 / AI 2 / 混合 3，回车默认本地 > ").strip() or "1"
                if mode not in ("1", "2", "3"):
                    print("无效选择，已取消扫描")
                    return None
                args.analyzer = {"1": "multi_language", "2": "ai", "3": "hybrid"}[mode]
                workers = input("并发数（回车使用默认值）> ").strip()
                if workers:
                    args.workers = int(workers)
                    if args.workers < 1:
                        raise ValueError("并发数必须为正整数")
                args.progress = input("显示进度条? (y/n): ").strip().lower() == "y"

            return args

        except Exception as e:
            print(f"❌ 参数创建失败: {e}")
            return None

    async def _show_config_status(self):
        """只显示状态，避免把环境变量中的凭据输出到终端。"""
        print("\n配置状态")
        print("OpenAI API 密钥", "已配置" if os.getenv("OPENAI_API_KEY") else "未配置")
        print("默认分析器  multi_language（本地）")
        print("缓存", "已启用" if self.cache_manager else "未启用")
        print("并发上限", self.app_config.analyzer.concurrent_limit)
        print("Python", sys.version.split()[0])
        print("工作目录", os.getcwd())
        print("使用 --config 载入 JSON / YAML，--workers 设置并发，--no-cache 关闭缓存。")
        print("运行 --gui 可编辑桌面扫描偏好。")
        input("\n按回车键返回主菜单...")
