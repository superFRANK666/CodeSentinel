"""All comparison formats use the same public, source-free document."""

from __future__ import annotations

import json
import re
from base64 import b64encode
from hashlib import sha256
from html import escape
from importlib.resources import files
from string import Template
from typing import Any

from .diff import STATES
from .inputs import LEVELS

NAMES = {
    "new": "新增",
    "escalated": "级别上升",
    "reduced": "级别下降",
    "absent": "未再出现",
    "unchanged": "级别不变",
    "unverified": "待核实",
}
SEVERITY = dict(zip(LEVELS, ("严重", "高危", "中危", "低危", "提示")))
GATE = {"off": "未设门槛", "pass": "检查通过", "fail": "触发门槛", "blocked": "对比受限"}
REASONS = {
    "before_incomplete": "上次有文件未完成扫描",
    "after_incomplete": "本次有文件未完成扫描",
    "missing_files": "上次扫描的部分文件不在本次范围内",
    "engine_changed": "分析器不同",
    "unknown_minimum": "旧版报告未记录最低严重级别",
    "below_minimum": "门槛低于扫描时的最低严重级别",
    "severity_changed": "最低严重级别不同或元数据不齐",
    "policy_changed": "规则或策略设置不同",
    "scope_changed": "两次 Windows 报告的文件范围不同",
    "empty_scope": "报告未包含文件",
    "incomplete_scan": "报告中的扫描未完整完成",
    "incremental_scan": "增量报告未覆盖全部文件",
    "baseline_filter": "报告使用了基线过滤",
    "incomplete_scope": "未分析全部选定文件",
}
ABSENCE_NOTE = "“未再出现”仅表示本次在已扫描文件中未观察到该条目，仍需确认修复情况。"


def _gate_text(gate: dict[str, Any]) -> str:
    text = GATE[gate["decision"]]
    if gate["threshold"]:
        text += f' · 新增或升级至{SEVERITY[gate["threshold"]]}及以上 {gate["matches"]} 项'
    return text


def _md(value: str) -> str:
    # Keep table cells intact and inert even if a path or rule contains Markdown.
    safe = re.sub(r"[|\x60\[\]\\!*_@~:]", lambda m: f"&#{ord(m[0])};", escape(value))
    return "<code>" + safe + "</code>"


def _at(pos: dict[str, Any] | None) -> str:
    if pos is None:
        return "—"
    line = f'L{pos["line"]}' if pos["line"] else "行号未知"
    if pos["column"] > 1:
        line += f':{pos["column"]}'
    return f'{SEVERITY[pos["severity"]]} · {line}'


def _text(review: dict[str, Any], markdown: bool) -> str:
    summary = review["summary"]
    coverage = review["coverage"]
    gate = review["gate"]
    rows = [
        ("# " if markdown else "") + "CodeSentinel 扫描对比",
        "",
        f'上次 {summary["before"]} 项 → 本次 {summary["after"]} 项 · {_gate_text(gate)}',
        "",
        " · ".join(f"{NAMES[key]} {summary[key]}" for key in STATES),
        f'其中位置变化 {summary["moved"]} 项',
        "",
    ]
    if coverage["reasons"]:
        rows.append("对比受限，" + "，".join(REASONS[key] for key in coverage["reasons"]) + "。")
        for file in coverage.get("files", []):
            name = _md(file["path"]) if markdown else file["path"]
            rows.append(f'- {name} ({file["before"] or "未扫描"} → {file["after"] or "未扫描"})')
        rows.append("")
    if review.get("changes"):
        if markdown:
            rows.extend(["| 状态 | 规则 | 文件 | 上次 | 本次 |", "|---|---|---|---|---|"])
        for change in review["changes"]:
            name = NAMES[change["status"]] + (" · 触发门槛" if change["triggers_gate"] else "")
            rule, path = change["rule"], change["path"]
            prev, now = _at(change["before"]), _at(change["after"])
            if markdown:
                rows.append(f"| {name} | {_md(rule)} | {_md(path)} | {prev} | {now} |")
            else:
                rows.append(f"{name}  {rule}  {path}  {prev} → {now}")
    if summary["absent"]:
        rows += ["", ABSENCE_NOTE]
    return "\n".join(rows).rstrip() + "\n"


def _coverage(coverage: dict[str, Any]) -> str:
    if coverage["complete"]:
        return ""
    info = "，".join(REASONS[r] for r in coverage["reasons"])
    detail = ""
    if coverage.get("files"):
        items = "".join(
            f'<li><bdi>{escape(f["path"])}</bdi> · {escape(f["before"] or "未扫描")} → {escape(f["after"] or "未扫描")}</li>'
            for f in coverage["files"]
        )
        detail = f'<details><summary>查看 {len(coverage["files"])} 个受影响的文件</summary><ul>{items}</ul></details>'
    return f"<aside><strong>对比受限</strong>　{info}。请使用相同设置重新完整扫描。{detail}</aside>"


def _chart(severity: dict[str, Any]) -> str:
    lines = []
    largest = max(sum(side.values()) for side in severity.values()) or 1
    for side, label in (("before", "上次"), ("after", "本次")):
        distribution = severity[side]
        segments = "".join(
            f'<i class="{level}" style="width:{distribution[level] / largest:.5%}" '
            f'title="{SEVERITY[level]} {distribution[level]}"></i>'
            for level in LEVELS
            if distribution[level]
        )
        lines.append(
            f'<div class="bar-line">{label}<div class="bar">{segments}</div><b>{sum(distribution.values())}</b></div>'
        )
    legend = "".join(
        f'<span><i class="{level}"></i>{SEVERITY[level]} '
        f'<b>{severity["before"][level]} → {severity["after"][level]}</b></span>'
        for level in LEVELS
    )
    return "".join(lines) + f'<div class="legend">{legend}</div>'


def _plain_row(change: dict[str, Any]) -> str:
    """Static fallback inside noscript. Active browsers only build rows on demand."""
    return (
        f'<tr><td>{NAMES[change["status"]]}</td>'
        f'<td class="subject"><bdi>{escape(change["rule"])}</bdi><bdi>{escape(change["path"])}</bdi></td>'
        f'<td>{_at(change["before"])}</td><td>{_at(change["after"])}</td></tr>'
    )


def _records(changes: list[dict[str, Any]]) -> str:
    # JSON in a script data block must not contain a literal closing tag.
    text = json.dumps(changes, ensure_ascii=False, separators=(",", ":"))
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _html(review: dict[str, Any]) -> str:
    template = files(__package__).joinpath("review.html").read_text(encoding="utf-8")
    script = template.split("<script>", 1)[1].split("</script>", 1)[0]
    script_hash = b64encode(sha256(script.encode()).digest()).decode()
    summary = review["summary"]
    gate = review["gate"]
    delta = summary["after"] - summary["before"]
    static = review["summary_only"] or not review.get("changes")
    tag = "div" if static else "button"
    cards = "".join(
        f'<{tag} class="metric {key}" data-filter="{key}"><span>{NAMES[key]}</span><b>{summary[key]}</b></{tag}>'
        for key in STATES
    )
    return Template(template).substitute(
        theme=files(__package__).joinpath("theme.css").read_text(encoding="utf-8"),
        script_hash=script_hash,
        decision=gate["decision"],
        gate=_gate_text(gate),
        cards=cards,
        hide_gate_filter="hidden" if static or not gate["matches"] else "",
        after=summary["after"],
        moved=summary["moved"],
        trend="up" if delta > 0 else "down" if delta < 0 else "flat",
        delta=f"净增 {delta}" if delta > 0 else f"净减 {-delta}" if delta < 0 else "总数不变",
        chart=_chart(review["severity"]),
        limits=_coverage(review["coverage"]),
        levels="".join(f'<option value="{k}">{v}</option>' for k, v in SEVERITY.items()),
        total=len(review.get("changes", [])),
        hidden="hidden" if static else "",
        message=(
            "仅显示汇总，文件路径和规则名已省略。"
            if review["summary_only"]
            else "两次报告均未记录条目。" if static else ""
        ),
        records=_records(review.get("changes", [])),
        rows="".join(_plain_row(change) for change in review.get("changes", [])),
        note=ABSENCE_NOTE if summary["absent"] else "",
    )


def render(review: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(review, ensure_ascii=False, indent=2) + "\n"
    if fmt == "html":
        return _html(review)
    return _text(review, markdown=fmt == "markdown")
