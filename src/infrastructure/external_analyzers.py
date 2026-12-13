#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
外部分析器调用模块
负责调用外部工具进行代码分析，如ESLint等
"""

import json
import logging
import subprocess
import shutil
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..core.interfaces import SeverityLevel, Vulnerability

logger = logging.getLogger(__name__)


class ExternalAnalyzerError(Exception):
    """外部分析器异常"""

    pass


def run_eslint_analysis(file_path: Path) -> List[Vulnerability]:
    """
    运行ESLint分析JavaScript文件

    Args:
        file_path: JavaScript文件路径

    Returns:
        List[Vulnerability]: 发现的漏洞列表

    Raises:
        ExternalAnalyzerError: 当ESLint不可用或分析失败时
    """
    logger.info(f"开始对文件 {file_path} 进行ESLint分析")

    # 验证文件存在性
    if not file_path.exists():
        logger.error(f"文件不存在: {file_path}")
        raise ExternalAnalyzerError(f"文件不存在: {file_path}")

    # 验证文件大小（避免分析过大文件）
    file_size = file_path.stat().st_size
    if file_size > 10 * 1024 * 1024:  # 10MB限制
        logger.warning(f"文件过大，跳过分析: {file_path} ({file_size} bytes)")
        raise ExternalAnalyzerError(f"文件过大: {file_path} ({file_size} bytes)")

    root = _eslint_root()
    if root is None:
        raise ExternalAnalyzerError("请配置 ESLint 安装目录")
    runner = Path(__file__).with_name("eslint-runner.cjs")
    try:
        result = subprocess.run(
            ["node", str(runner), str(root), "input" + file_path.suffix.lower()],
            input=file_path.read_bytes(), capture_output=True, timeout=60, cwd=runner.parent,
        )
        if result.returncode:
            raise ExternalAnalyzerError(result.stderr.decode("utf-8", errors="replace")[:1200])
        report = json.loads(result.stdout)
        if not isinstance(report, list) or not report or "messages" not in report[0]:
            raise ExternalAnalyzerError("ESLint 报告不完整")
        return _convert_eslint_results(report, file_path)
    except subprocess.TimeoutExpired as exc:
        raise ExternalAnalyzerError("ESLint 分析超时") from exc
    except (OSError, ValueError) as exc:
        raise ExternalAnalyzerError(f"ESLint 调用失败: {exc}") from exc


def _convert_eslint_results(eslint_results: List[Dict], file_path: Path) -> List[Vulnerability]:
    """
    将ESLint结果转换为Vulnerability对象

    Args:
        eslint_results: ESLint输出的JSON结果
        file_path: 分析的文件路径

    Returns:
        List[Vulnerability]: 转换后的漏洞列表
    """
    vulnerabilities = []

    for file_result in eslint_results:
        if not file_result.get("messages"):
            continue

        for message in file_result.get("messages", []):
            if message.get("fatal") or not message.get("ruleId"):
                raise ExternalAnalyzerError(message.get("message", "ESLint 解析失败"))
            # 获取漏洞信息
            rule_id = message.get("ruleId", "unknown")
            severity = message.get("severity", 1)  # 1=warning, 2=error
            line = message.get("line", 0)
            message_text = message.get("message", "")

            # 转换严重程度
            if severity == 2:
                severity_level = SeverityLevel.HIGH
            elif severity == 1:
                severity_level = SeverityLevel.MEDIUM
            else:
                severity_level = SeverityLevel.LOW

            # 安全相关的规则提升严重程度
            if _is_security_rule(rule_id):
                if severity_level == SeverityLevel.MEDIUM:
                    severity_level = SeverityLevel.HIGH
                elif severity_level == SeverityLevel.LOW:
                    severity_level = SeverityLevel.MEDIUM

            # 创建漏洞对象
            vulnerability = Vulnerability(
                type=rule_id,
                severity=severity_level,
                line=line,
                description=message_text,
                remediation=_get_remediation_for_rule(rule_id),
                code_snippet=_extract_code_snippet(file_path, line),
                confidence=0.9,  # ESLint置信度较高
                cwe_id=_get_cwe_for_rule(rule_id),
                owasp_category=_get_owasp_category_for_rule(rule_id),
            )

            vulnerabilities.append(vulnerability)

    return vulnerabilities


def _is_security_rule(rule_id: str) -> bool:
    """判断是否为安全相关规则"""
    security_rules = [
        "security/detect-eval-with-expression",
        "security/detect-no-csrf-before-method-override",
        "security/detect-non-literal-fs-filename",
        "security/detect-non-literal-regexp",
        "security/detect-non-literal-require",
        "security/detect-object-injection",
        "security/detect-possible-timing-attacks",
        "security/detect-pseudoRandomBytes",
        "no-eval",
        "no-implied-eval",
        "no-new-func",
        "no-script-url",
    ]
    return rule_id in security_rules


def _get_remediation_for_rule(rule_id: str) -> str:
    """获取规则的修复建议"""
    remediation_map = {
        "security/detect-eval-with-expression": "避免使用eval()函数，使用JSON.parse()或其他安全的替代方案",
        "security/detect-no-csrf-before-method-override": "在方法重写之前添加CSRF保护",
        "security/detect-non-literal-fs-filename": "验证和清理文件名，避免路径遍历攻击",
        "security/detect-non-literal-regexp": "避免使用动态正则表达式，或进行严格的输入验证",
        "security/detect-non-literal-require": "验证模块路径，避免任意代码执行",
        "security/detect-object-injection": "避免将用户输入直接用作对象属性名",
        "security/detect-possible-timing-attacks": "使用恒定时间比较函数避免时序攻击",
        "security/detect-pseudoRandomBytes": "使用加密安全的随机数生成器",
        "no-eval": "避免使用eval()，使用更安全的替代方案如JSON.parse()",
        "no-implied-eval": "避免使用setTimeout/setInterval的字符串参数形式",
        "no-new-func": "避免使用Function构造函数，使用函数声明或箭头函数",
        "no-script-url": "避免使用javascript: URL，使用事件处理器代替",
    }

    return remediation_map.get(rule_id, "请参考ESLint文档获取具体的修复建议")


def _get_cwe_for_rule(rule_id: str) -> Optional[str]:
    """获取规则对应的CWE编号"""
    cwe_map = {
        "security/detect-eval-with-expression": "CWE-94",
        "security/detect-non-literal-fs-filename": "CWE-22",
        "security/detect-non-literal-require": "CWE-94",
        "security/detect-object-injection": "CWE-94",
        "security/detect-possible-timing-attacks": "CWE-208",
        "security/detect-pseudoRandomBytes": "CWE-338",
        "no-eval": "CWE-94",
        "no-implied-eval": "CWE-94",
        "no-new-func": "CWE-94",
        "no-script-url": "CWE-79",
    }

    return cwe_map.get(rule_id)


def _get_owasp_category_for_rule(rule_id: str) -> Optional[str]:
    """获取规则对应的OWASP分类"""
    owasp_map = {
        "security/detect-eval-with-expression": "A03:2021 – Injection",
        "security/detect-non-literal-fs-filename": "A01:2021 – Broken Access Control",
        "security/detect-non-literal-require": "A03:2021 – Injection",
        "security/detect-object-injection": "A03:2021 – Injection",
        "security/detect-possible-timing-attacks": "A02:2021 – Cryptographic Failures",
        "security/detect-pseudoRandomBytes": "A02:2021 – Cryptographic Failures",
        "no-eval": "A03:2021 – Injection",
        "no-implied-eval": "A03:2021 – Injection",
        "no-new-func": "A03:2021 – Injection",
        "no-script-url": "A03:2021 – Injection",
    }

    return owasp_map.get(rule_id)


def _extract_code_snippet(file_path: Path, line_number: int, context_lines: int = 3) -> str:
    """
    从文件中提取代码片段

    Args:
        file_path: 文件路径
        line_number: 目标行号
        context_lines: 上下文行数

    Returns:
        str: 代码片段
    """
    try:
        if not file_path.exists():
            return f"文件不存在: {file_path}"

        with open(file_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

        start_line = max(0, line_number - 1 - context_lines)
        end_line = min(len(lines), line_number + context_lines)

        snippet_lines = []
        for i in range(start_line, end_line):
            line_indicator = ">>> " if i == line_number - 1 else "    "
            snippet_lines.append(f"{line_indicator}{i + 1:4d}: {lines[i].rstrip()}")

        return "\n".join(snippet_lines)

    except Exception as e:
        logger.warning(f"提取代码片段失败: {e}")
        return f"无法提取代码片段: {str(e)}"


def _eslint_root() -> Optional[Path]:
    configured = os.getenv("CODESENTINEL_ESLINT_DIR")
    if configured:
        return Path(configured).expanduser().resolve()
    executable = shutil.which("eslint")
    if not executable:
        return None
    path = Path(executable).resolve()
    # npm creates .cmd launchers on Windows and symlinks on Unix.
    if path.suffix.lower() == ".cmd":
        return path.parent.parent if path.parent.name == ".bin" else path.parent
    return path.parent.parent


def get_eslint_version() -> Optional[str]:
    root = _eslint_root()
    if root and shutil.which("node"):
        for folder in (root / "node_modules" / "eslint", root):
            try:
                package = json.loads((folder / "package.json").read_text(encoding="utf-8"))
                if package.get("name") == "eslint":
                    return package["version"]
            except (OSError, ValueError, KeyError):
                continue
    return None


def check_eslint_availability() -> bool:
    return get_eslint_version() is not None


def install_eslint_dependencies():
    print("请按 README 安装 Node.js 依赖并设置 CODESENTINEL_ESLINT_DIR")


def validate_eslint_setup() -> Dict[str, Any]:
    version = get_eslint_version()
    root = _eslint_root()
    return {
        "eslint_available": bool(version),
        "version": version,
        "security_plugin_available": bool(root and any(
            (folder / "eslint-plugin-security").exists()
            for folder in (root / "node_modules", root.parent)
        )),
        "config_available": Path(__file__).with_name("eslint-rules.json").is_file(),
        "recommendations": [] if version else ["请按 README 配置 CODESENTINEL_ESLINT_DIR"],
    }
