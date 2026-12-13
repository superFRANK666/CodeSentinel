#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
缓存管理器实现模块
提供文件缓存和内存缓存支持,用于增量分析
"""

import hashlib
import json
import logging
import re
from tempfile import NamedTemporaryFile
import time
from pathlib import Path
from typing import Any, Dict, Optional

from ..core.interfaces import AnalysisResult, ICacheManager

logger = logging.getLogger(__name__)


class FileCacheManager(ICacheManager):
    """文件缓存管理器"""

    _HASH_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")

    def __init__(self, cache_dir: str = "./cache", ttl: int = 3600):
        self.cache_dir = Path(cache_dir)
        self.ttl = ttl

    def get_cached_result(self, file_hash: str) -> Optional[AnalysisResult]:
        """获取缓存的分析结果"""
        if not self._is_valid_file_hash(file_hash):
            return None

        try:
            cache_file = self._get_cache_file_path(file_hash)
            if not cache_file.is_file():
                return None
            # 检查缓存是否过期
            if self._is_cache_expired(cache_file):
                self._remove_cache_file(file_hash)
                return None

            # 读取缓存数据
            with open(cache_file, "r", encoding="utf-8") as f:
                cache_data = json.load(f)

            return self._deserialize_result(cache_data)
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return None

    def cache_result(self, file_hash: str, result: AnalysisResult) -> None:
        """跨进程写入时，每个写入者只清理自己的临时文件。"""
        if not self._is_valid_file_hash(file_hash) or result.analysis_status != "completed":
            return
        temporary = None
        try:
            target = self._get_cache_file_path(file_hash)
            target.parent.mkdir(parents=True, exist_ok=True)
            data = self._serialize_result(result)
            data.update(_timestamp=time.time(), _ttl=self.ttl)
            with NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent, delete=False) as stream:
                temporary = Path(stream.name)
                json.dump(data, stream, ensure_ascii=False)
            temporary.replace(target)
        except (OSError, ValueError, TypeError) as exc:
            logger.warning("缓存写入失败: %s", exc)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def is_cache_valid(self, file_path: Path, file_hash: str) -> bool:
        """检查缓存是否有效 - 基于文件内容哈希的验证"""
        if not self._is_valid_file_hash(file_hash):
            return False

        # 检查文件是否存在
        if not file_path.exists():
            return False

        # 检查缓存是否存在
        cached_result = self.get_cached_result(file_hash)
        if cached_result is None:
            return False

        # 计算文件内容的实际哈希值
        try:
            current_file_hash = self._calculate_file_hash(file_path)

            # 如果文件内容哈希值不匹配,说明文件已被修改,缓存无效
            if current_file_hash != file_hash:
                logger.debug(f"文件内容已修改,缓存无效: {file_path}")
                return False

            # 检查缓存是否过期（基于时间）
            cache_file = self._get_cache_file_path(file_hash)
            if cache_file.exists():
                cache_age = time.time() - cache_file.stat().st_mtime
                if cache_age > self.ttl:
                    logger.debug(f"缓存已过期：{file_path}")
                    return False

            return True

        except Exception as e:
            logger.warning(f"缓存验证失败 {file_path}: {e}")
            return False

    def _calculate_file_hash(self, file_path: Path) -> str:
        """计算文件内容的SHA-256哈希值"""
        try:
            with open(file_path, "rb") as f:
                file_content = f.read()
                return hashlib.sha256(file_content).hexdigest()
        except Exception as e:
            logger.error(f"计算文件哈希失败 {file_path}: {e}")
            return ""  # 返回空字符串表示计算失败

    def _entries(self):
        if self.cache_dir.is_symlink():
            return
        for entry in self.cache_dir.glob("*/*.json"):
            if (not entry.parent.is_symlink() and not entry.is_symlink()
                    and self._is_valid_file_hash(entry.stem) and entry.parent.name == entry.stem[:2]):
                yield entry

    def clear_cache(self) -> None:
        for entry in self._entries():
            entry.unlink(missing_ok=True)

    def cleanup_expired_cache(self) -> int:
        count = 0
        for entry in self._entries():
            if self._is_cache_expired(entry):
                entry.unlink(missing_ok=True)
                count += 1
        return count

    def get_cache_stats(self) -> Dict[str, Any]:
        """获取缓存统计信息"""
        stats = {
            "memory_cache_size": 0,
            "cache_dir": str(self.cache_dir),
            "ttl": self.ttl,
        }

        try:
            # 计算文件缓存大小
            if self.cache_dir.exists():
                cache_files = list(self._entries())
                stats["file_cache_count"] = len(cache_files)
                stats["total_cache_size"] = sum(f.stat().st_size for f in cache_files)
                stats["cache_dir_size"] = self._get_dir_size(self.cache_dir)
            else:
                stats["file_cache_count"] = 0
                stats["total_cache_size"] = 0
                stats["cache_dir_size"] = 0

        except Exception:
            stats["file_cache_count"] = 0
            stats["total_cache_size"] = 0
            stats["cache_dir_size"] = 0

        return stats

    def _get_cache_file_path(self, file_hash: str) -> Path:
        """获取缓存文件路径"""
        if not self._is_valid_file_hash(file_hash):
            raise ValueError(f"Invalid cache hash: {file_hash}")

        # 使用哈希值的前2位作为子目录,避免单个目录文件过多
        subdir = file_hash[:2]
        cache_subdir = self.cache_dir / subdir
        if self.cache_dir.is_symlink() or cache_subdir.is_symlink():
            raise ValueError("缓存子目录不能是符号链接")
        return cache_subdir / f"{file_hash}.json"

    def _is_valid_file_hash(self, file_hash: str) -> bool:
        """Validate cache keys before using them as path components."""
        return bool(self._HASH_PATTERN.fullmatch(file_hash))

    def _is_cache_expired(self, cache_file: Path) -> bool:
        """检查缓存是否过期"""
        try:
            current_time = time.time()
            file_age = current_time - cache_file.stat().st_mtime
            return file_age > self.ttl
        except Exception:
            return True

    def _remove_cache_file(self, file_hash: str) -> None:
        """删除缓存文件"""
        try:
            cache_file = self._get_cache_file_path(file_hash)
            if cache_file.exists():
                cache_file.unlink()
        except Exception:
            pass

    def _serialize_result(self, result: AnalysisResult) -> Dict[str, Any]:
        """序列化分析结果"""
        return {
            "file_path": result.file_path,
            "file_size": result.file_size,
            "analysis_status": result.analysis_status,
            "vulnerabilities": [
                {
                    "type": v.type,
                    "severity": v.severity.value,
                    "line": v.line,
                    "description": v.description,
                    "remediation": v.remediation,
                    "code_snippet": v.code_snippet,
                    "confidence": v.confidence,
                    "cwe_id": v.cwe_id,
                    "owasp_category": v.owasp_category,
                }
                for v in result.vulnerabilities
            ],
            "security_score": result.security_score,
            "recommendations": result.recommendations,
            "analysis_time": result.analysis_time,
            "pre_analysis_info": result.pre_analysis_info,
        }

    def _deserialize_result(self, data: Dict[str, Any]) -> AnalysisResult:
        """反序列化分析结果"""
        from ..core.interfaces import SeverityLevel, Vulnerability

        vulnerabilities = []
        for vuln_data in data.get("vulnerabilities", []):
            vulnerability = Vulnerability(
                type=vuln_data["type"],
                severity=SeverityLevel(vuln_data["severity"]),
                line=vuln_data["line"],
                description=vuln_data["description"],
                remediation=vuln_data["remediation"],
                code_snippet=vuln_data["code_snippet"],
                confidence=vuln_data.get("confidence", 0.8),
                cwe_id=vuln_data.get("cwe_id"),
                owasp_category=vuln_data.get("owasp_category"),
            )
            vulnerabilities.append(vulnerability)

        return AnalysisResult(
            file_path=data["file_path"],
            file_size=data["file_size"],
            analysis_status=data["analysis_status"],
            vulnerabilities=vulnerabilities,
            security_score=data["security_score"],
            recommendations=data["recommendations"],
            analysis_time=data["analysis_time"],
            pre_analysis_info=data.get("pre_analysis_info"),
        )

    def _get_dir_size(self, path: Path) -> int:
        """获取目录大小"""
        try:
            total_size = 0
            for item in path.rglob("*"):
                if item.is_file():
                    total_size += item.stat().st_size
            return total_size
        except Exception:
            return 0


class MemoryCacheManager(ICacheManager):
    """内存缓存管理器"""

    def __init__(self, max_size: int = 1000, ttl: int = 3600):
        self.max_size = max_size
        self.ttl = ttl
        self._cache: Dict[str, tuple[AnalysisResult, float]] = {}

    def get_cached_result(self, file_hash: str) -> Optional[AnalysisResult]:
        """获取缓存的分析结果"""
        if file_hash not in self._cache:
            return None

        result, timestamp = self._cache[file_hash]
        current_time = time.time()

        # 检查是否过期
        if current_time - timestamp > self.ttl:
            del self._cache[file_hash]
            return None

        return result

    def cache_result(self, file_hash: str, result: AnalysisResult) -> None:
        """缓存分析结果"""
        current_time = time.time()

        if self.max_size <= 0 or result.analysis_status != "completed":
            return
        self._cache.pop(file_hash, None)
        if len(self._cache) >= self.max_size:
            del self._cache[next(iter(self._cache))]

        self._cache[file_hash] = (result, current_time)

    def is_cache_valid(self, file_path: Path, file_hash: str) -> bool:
        """检查缓存是否有效"""
        # 内存缓存只检查是否存在和过期
        result = self.get_cached_result(file_hash)
        return result is not None

    def clear_cache(self) -> None:
        """清空缓存"""
        self._cache.clear()

    def get_cache_stats(self) -> Dict[str, Any]:
        """获取缓存统计信息"""
        return {
            "cache_size": len(self._cache),
            "max_size": self.max_size,
            "ttl": self.ttl,
            "memory_usage": "low",  # 内存使用相对较低
        }
