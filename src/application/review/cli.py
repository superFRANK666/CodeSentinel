"""Separate CLI so review never initializes analyzers, plugins, configuration or cache."""

import argparse
import sys
from pathlib import Path

from ...infrastructure.report_output import report_target
from .diff import compare
from .inputs import LEVELS, ReportError, read_report
from .render import render


def compare_cli(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog=f"{Path(sys.argv[0]).name} compare",
        description="离线对比两份 CodeSentinel JSON 报告或精简快照。先传上次报告，再传本次报告。",
        epilog="退出码 0 正常，1 写入失败，2 参数或报告无效，11 触发门槛，12 对比范围不完整。",
        allow_abbrev=False,
    )
    parser.add_argument("before", type=Path, help="上次扫描 JSON 或快照")
    parser.add_argument("after", type=Path, help="本次扫描 JSON 或快照")
    parser.add_argument(
        "-f", "--format", choices=("console", "json", "markdown", "html"), default="console"
    )
    parser.add_argument("-o", "--output", type=Path, help="写入文件，默认输出到标准输出")
    parser.add_argument("--before-root", help="从上次报告的文件路径中去掉的目录前缀")
    parser.add_argument("--after-root", help="从本次报告的文件路径中去掉的目录前缀")
    parser.add_argument("--fail-on-new", choices=LEVELS, help="新增或升级到指定级别及以上时返回 11")
    parser.add_argument("--summary-only", action="store_true", help="仅汇总，不输出文件路径和规则名")
    args = parser.parse_args(argv)
    try:
        before = read_report(args.before, args.before_root)
        after = read_report(args.after, args.after_root)
        review = compare(before, after, args.fail_on_new, args.summary_only)
    except (ReportError, OSError) as exc:
        parser.error(str(exc))
    try:
        text = render(review, args.format)
        if args.output:
            with report_target(args.output, [args.before, args.after]) as temporary:
                temporary.write_text(text, encoding="utf-8")
        else:
            sys.stdout.write(text)
    except (OSError, ValueError) as exc:
        print(f"对比报告写入失败。{exc}", file=sys.stderr)
        return 1
    return int(review["gate"]["exit_code"])
