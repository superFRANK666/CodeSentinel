#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unit tests for file input validation
"""

from src.core.input_validator import FileValidator


class TestFileValidator:
    """Test cases for FileValidator."""

    def test_validate_file_path_rejects_sibling_directory_prefix(self, monkeypatch, tmp_path):
        """Sibling paths with a shared string prefix should not pass containment."""
        workspace = tmp_path / "repo"
        sibling = tmp_path / "repo_evil"
        workspace.mkdir()
        sibling.mkdir()
        outside_file = sibling / "sample.py"
        outside_file.write_text("print('outside')\n")
        monkeypatch.chdir(workspace)

        result = FileValidator().validate_file_path(outside_file)

        assert result.is_valid is False
        assert result.risk_level == "critical"


def test_validation_pipeline_and_early_exits(tmp_path, monkeypatch):
    from src.core.input_validator import validate_file_safety

    monkeypatch.chdir(tmp_path)
    validator = FileValidator()
    source = tmp_path / "example.py"
    assert not validator.validate_file_path(source).is_valid
    assert not validator.validate_file_path(tmp_path).is_valid
    source.write_text("message = '中文'\n", encoding="utf-8")
    valid, checks = validate_file_safety(source)
    assert valid and len(checks) == 4
    other = source.with_suffix(".unsupported")
    other.touch()
    valid, checks = validate_file_safety(other)
    assert not valid and len(checks) == 1
    source.write_bytes(b"")
    assert not validator.validate_file_size(source).is_valid
    assert not validator.validate_file_content(source).is_valid
    source.write_bytes(b"\x00" * 64)
    assert validator.validate_file_content(source).details["binary_ratio"] == 1
    source.write_bytes(b"\x01" + b"x" * 99)
    assert not validator.validate_file_content(source).is_valid
    validator.max_file_size_mb = 0
    assert not validator.validate_file_size(source).is_valid
    monkeypatch.setattr("os.access", lambda path, mode: path == source)
    assert validator.validate_file_permissions(source).risk_level == "medium"
    monkeypatch.setattr("os.access", lambda *_: False)
    assert not validator.validate_file_permissions(source).is_valid


def test_sanitizer_keeps_ordinary_content():
    from src.core.input_validator import sanitize_code_content, validate_content_safety

    assert validate_content_safety("x = 42").is_valid
    assert sanitize_code_content("x = 42") == "x = 42"
    assert not validate_content_safety("input()").is_valid
    assert "input(" not in sanitize_code_content("input()")
