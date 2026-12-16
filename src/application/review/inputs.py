"""Validate saved reports and discard everything unrelated to a comparison."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

LEVELS = ("critical", "high", "medium", "low", "info")
SNAPSHOT = "codesentinel.snapshot.v1"
STATUSES = ("completed", "partial", "failed", "error", "unsupported", "skipped")
MAX_BYTES = 64 * 1024 * 1024
_BAD_TEXT = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069\ud800-\udfff]")


class ReportError(ValueError):
    """The input is not a usable CodeSentinel report."""


@dataclass(frozen=True, slots=True)
class Finding:
    path: str
    rule: str
    severity: str
    line: int
    column: int
    anchor: str = ""


@dataclass(slots=True)
class Report:
    source: str
    engine: str
    minimum: str | None
    findings: list[Finding]
    files: dict[str, str]
    # The wrapper exposes a digest of the entire selection instead of a file list.
    scope_digest: str | None = None
    policy: str = ""
    limitations: tuple[str, ...] = ()


def _label(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 4096 or _BAD_TEXT.search(value):
        raise ReportError(f"{field} 需要有效的单行文本")
    return value


def _choice(value: Any, options: tuple[str, ...], field: str) -> str:
    if not isinstance(value, str) or value not in options:
        raise ReportError(f"{field} 无效")
    return value


def _number(value: Any, field: str) -> int:
    if type(value) is not int or not 0 <= value <= 2**31 - 1:
        raise ReportError(f"{field} 需要非负整数")
    return value


def _object(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ReportError("预期 JSON 对象")
    return value


def _array(value: Any, field: str) -> list[Any]:
    if not isinstance(value, list):
        raise ReportError(f"{field} 需要数组")
    return value


def _check_count(data: dict[str, Any], field: str, actual: int) -> None:
    if _number(data.get(field), field) != actual:
        raise ReportError(f"{field} 与报告明细不符")


def relative_path(value: Any, root: str | None = None) -> str:
    """Operate lexically. A report can come from another OS or a deleted checkout."""
    value = _label(value, "path").replace("\\", "/")
    windows = bool(PureWindowsPath(value).drive)
    kind = PureWindowsPath if windows else PurePosixPath
    path = kind(value)
    if root:
        prefix = kind(_label(root, "root").replace("\\", "/"))
        if ".." in prefix.parts:
            raise ReportError("根目录不能含有 ..")
        try:
            path = path.relative_to(prefix)
        except ValueError:
            raise ReportError("报告中的文件不在指定根目录内") from None
    if path.anchor or not path.parts or ".." in path.parts or PureWindowsPath(path.as_posix()).drive:
        raise ReportError(
            "需要项目相对路径。绝对路径请指定 --before-root 或 --after-root，路径不能含有 .."
        )
    return path.as_posix()


def _anchor(text: Any) -> str:
    # Never print a snippet or a digest in the comparison itself.
    if not isinstance(text, str) or not text.strip():
        return ""
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def snapshot_document(results: dict[str, Any]) -> dict[str, Any]:
    """Compact scan output. Never serialize recommendations, source or configuration."""
    summary = results["scan_summary"]
    root = Path(summary.get("project_root", Path.cwd())).absolute()
    files = []
    for item in results["file_results"]:
        try:
            path = Path(item.file_path).resolve().relative_to(root)
        except ValueError:
            raise ReportError("生成快照时请从项目共同根目录运行，或指定单个目标目录") from None
        rows = []
        for v in item.vulnerabilities:
            row = {
                "rule": _label(v.type, "rule"),
                "line": _number(v.line, "line"),
                "severity": v.severity.value,
            }
            anchor = _anchor(v.code_snippet)
            if anchor:
                row["anchor"] = anchor
            rows.append(row)
        files.append(
            {"path": relative_path(path.as_posix()), "status": item.analysis_status, "findings": rows}
        )
    return {
        "schema": SNAPSHOT,
        "analysis_engine": summary["analysis_engine"],
        "minimum_severity": summary["minimum_severity"],
        "total_files": len(files),
        "total_findings": summary["total_vulnerabilities"],
        "files": files,
    }


def _python(data: dict[str, Any], root: str | None, compact: bool) -> Report:
    meta = data if compact else _object(data.get("scan_metadata"))
    summary = data if compact else _object(data.get("summary"))
    engine = _choice(
        meta.get("analysis_engine"), ("local", "multi_language", "ai", "hybrid"), "analysis_engine"
    )
    minimum = None
    if compact or "minimum_severity" in meta:
        minimum = _choice(meta.get("minimum_severity"), LEVELS, "minimum_severity")
    files: dict[str, str] = {}
    findings = []
    for entry in _array(data.get("files" if compact else "results"), "files"):
        file = _object(entry)
        name = file.get("path" if compact else "file_path")
        if not compact and not root and "project_path" in file:
            _label(name, "file_path")
            name = file["project_path"]
        path = relative_path(name, root)
        if path in files:
            raise ReportError("报告中存在重复文件路径")
        files[path] = _choice(file.get("status" if compact else "analysis_status"), STATUSES, "status")
        for raw in _array(file.get("findings" if compact else "vulnerabilities"), "findings"):
            row = _object(raw)
            anchor = row.get("anchor", "") if compact else _anchor(row.get("code_snippet"))
            if not isinstance(anchor, str) or (anchor and not re.fullmatch(r"[0-9a-f]{64}", anchor)):
                raise ReportError("anchor 需要 SHA-256 摘要")
            findings.append(
                Finding(
                    path,
                    _label(row.get("rule" if compact else "type"), "rule"),
                    _choice(row.get("severity"), LEVELS, "severity"),
                    _number(row.get("line"), "line"),
                    1,
                    anchor,
                )
            )
    _check_count(summary, "total_files", len(files))
    _check_count(summary, "total_findings" if compact else "total_vulnerabilities", len(findings))
    if not compact:
        _check_count(summary, "failed_files", sum(s != "completed" for s in files.values()))
    return Report("python", "multi_language" if engine == "local" else engine, minimum, findings, files)


def _wrapper(data: dict[str, Any], root: str | None) -> Report:
    summary = _object(data.get("scan_summary"))
    meta = _object(data.get("metadata"))
    diag = _object(data.get("diagnostics"))
    scope = _object(diag.get("scope"))
    config = _object(data.get("effective_config"))
    limitations = []
    if summary.get("status") != "completed" or summary.get("completeness") != "full":
        limitations.append("incomplete_scan")
    if summary.get("scan_mode") != "full":
        limitations.append("incremental_scan")
    if diag.get("baseline") is not None or config.get("baseline_file"):
        limitations.append("baseline_filter")
    selected = _number(scope.get("selected_files"), "selected_files")
    if not selected or _number(scope.get("analyzed_files"), "analyzed_files") != selected:
        limitations.append("incomplete_scope")
    settings = {
        k: config.get(k)
        for k in (
            "ruleset_version",
            "min_confidence",
            "min_confidence_level",
            "enable",
            "policy_id",
            "policy_pack_version",
            "policy_enabled_categories",
            "policy_disabled_categories",
            "policy_rule_overrides",
            "policy_severity_overrides",
            "secret_entropy_threshold",
            "secret_min_token_length",
            "secret_max_file_bytes",
            "dependency_max_file_bytes",
        )
    }
    settings["auxiliary"] = meta.get("enabled_auxiliary_analyzers")
    findings = []
    for raw in _array(data.get("findings"), "findings"):
        row = _object(raw)
        loc = _object(row.get("location"))
        findings.append(
            Finding(
                relative_path(loc.get("file"), root),
                _label(row.get("rule_id"), "rule_id"),
                _choice(row.get("normalized_severity", row.get("severity")), LEVELS, "severity"),
                _number(loc.get("line"), "line"),
                _number(loc.get("column"), "column"),
                _anchor(row.get("evidence")),
            )
        )
    _check_count(summary, "findings_total", len(findings))
    return Report(
        "wrapper",
        _label(meta.get("analyzer_mode"), "analyzer_mode"),
        _choice(config.get("min_severity"), LEVELS, "min_severity"),
        findings,
        {},
        _label(scope.get("selected_digest"), "selected_digest"),
        json.dumps(settings, sort_keys=True),
        tuple(limitations),
    )


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ReportError("JSON 对象存在重复字段")
    return obj


def read_report(path: Path, root: str | None = None) -> Report:
    size = path.stat().st_size
    if not path.is_file() or size > MAX_BYTES:
        raise ReportError("请选择不超过 64 MiB 的普通 JSON 文件")
    try:
        with path.open("rb") as stream:
            content = stream.read(size + 1)
        if len(content) != size:
            raise ReportError("读取时报告大小发生变化，请重新对比")
        data = _object(json.loads(content.decode("utf-8-sig"), object_pairs_hook=_unique))
        if data.get("schema") == SNAPSHOT:
            return _python(data, root, compact=True)
        if "results" in data and "findings" not in data:
            return _python(data, root, compact=False)
        if "findings" in data and "results" not in data:
            return _wrapper(data, root)
        raise ReportError("请选择 CodeSentinel 扫描 JSON 或 v1 快照")
    except ReportError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ReportError("报告需要有效的 UTF-8 JSON") from exc
