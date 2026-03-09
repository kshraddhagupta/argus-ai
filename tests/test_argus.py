"""Argus — Unit tests.

Tests covering models, secret detection, language detection,
and report rendering.
"""

from __future__ import annotations

import pytest
from pathlib import Path

from argus.models import (
    CodeLocation,
    ComplianceMapping,
    FixSuggestion,
    Issue,
    IssueCategory,
    Language,
    FileProfile,
    RepoProfile,
    Severity,
)
from argus.analyzers.detector import LanguageDetector
from argus.analyzers.secrets import SecretDetector


# ---------------------------------------------------------------------------
# Model tests
# ---------------------------------------------------------------------------


class TestIssueModel:
    def test_priority_score_critical(self) -> None:
        issue = Issue(
            id="TEST-001",
            title="SQL Injection",
            description="Test",
            severity=Severity.CRITICAL,
            category=IssueCategory.SECURITY,
            location=CodeLocation(file_path="test.py"),
            false_positive_likelihood=0.0,
        )
        assert issue.priority_score == 10.0

    def test_priority_score_with_fp(self) -> None:
        issue = Issue(
            id="TEST-002",
            title="Test Issue",
            description="Test",
            severity=Severity.HIGH,
            category=IssueCategory.CODE_QUALITY,
            location=CodeLocation(file_path="test.py"),
            false_positive_likelihood=0.5,
        )
        assert issue.priority_score == 3.5

    def test_compliance_mapping_defaults(self) -> None:
        issue = Issue(
            id="TEST-003",
            title="Test",
            description="Test",
            severity=Severity.LOW,
            category=IssueCategory.STYLE,
            location=CodeLocation(file_path="test.py"),
        )
        assert issue.compliance.owasp == []
        assert issue.compliance.cwe == []


class TestRepoAnalysisResult:
    def test_health_score_no_issues(self) -> None:
        from argus.models import RepoAnalysisResult
        result = RepoAnalysisResult(
            scan_id="TEST123",
            repo_profile=RepoProfile(root_path="/tmp"),
        )
        assert result.health_score == 100

    def test_health_score_penalizes_critical(self) -> None:
        from argus.models import RepoAnalysisResult
        issues = [
            Issue(
                id=f"T-{i:03d}",
                title="Critical Issue",
                description="Test",
                severity=Severity.CRITICAL,
                category=IssueCategory.SECURITY,
                location=CodeLocation(file_path="a.py"),
            )
            for i in range(5)
        ]
        result = RepoAnalysisResult(
            scan_id="TEST456",
            repo_profile=RepoProfile(root_path="/tmp"),
            all_issues=issues,
        )
        assert result.health_score == max(0, 100 - 5 * 15)

    def test_severity_summary(self) -> None:
        from argus.models import RepoAnalysisResult
        issues = [
            Issue(id="A", title="A", description="A", severity=Severity.CRITICAL,
                  category=IssueCategory.SECURITY, location=CodeLocation(file_path="a.py")),
            Issue(id="B", title="B", description="B", severity=Severity.HIGH,
                  category=IssueCategory.SECURITY, location=CodeLocation(file_path="b.py")),
            Issue(id="C", title="C", description="C", severity=Severity.HIGH,
                  category=IssueCategory.SECURITY, location=CodeLocation(file_path="c.py")),
        ]
        result = RepoAnalysisResult(
            scan_id="TEST789",
            repo_profile=RepoProfile(root_path="/tmp"),
            all_issues=issues,
        )
        assert result.severity_summary["critical"] == 1
        assert result.severity_summary["high"] == 2


# ---------------------------------------------------------------------------
# Language detector tests
# ---------------------------------------------------------------------------


class TestLanguageDetector:
    def test_python_detection(self, tmp_path: Path) -> None:
        detector = LanguageDetector(tmp_path)
        assert detector.detect_file_language(Path("main.py")) == Language.PYTHON

    def test_typescript_detection(self, tmp_path: Path) -> None:
        detector = LanguageDetector(tmp_path)
        assert detector.detect_file_language(Path("app.tsx")) == Language.TYPESCRIPT

    def test_go_detection(self, tmp_path: Path) -> None:
        detector = LanguageDetector(tmp_path)
        assert detector.detect_file_language(Path("main.go")) == Language.GO

    def test_unknown_extension(self, tmp_path: Path) -> None:
        detector = LanguageDetector(tmp_path)
        assert detector.detect_file_language(Path("binary.bin")) == Language.UNKNOWN

    def test_is_test_file_python(self, tmp_path: Path) -> None:
        detector = LanguageDetector(tmp_path)
        assert detector.is_test_file(Path("tests/test_main.py"))
        assert detector.is_test_file(Path("main_test.go"))
        assert not detector.is_test_file(Path("main.py"))

    def test_missing_files_detection(self, tmp_path: Path) -> None:
        detector = LanguageDetector(tmp_path)
        flags = {
            "has_gitignore": False,
            "has_env_example": True,
            "has_readme": False,
            "has_license": True,
            "has_ci_config": False,
            "has_tests": False,
            "has_lock_file": True,
        }
        missing = detector.compute_missing_files(flags)
        assert any(".gitignore" in m for m in missing)
        assert any("README" in m for m in missing)
        assert not any("LICENSE" in m for m in missing)


# ---------------------------------------------------------------------------
# Secret detector tests
# ---------------------------------------------------------------------------


class TestSecretDetector:
    def test_aws_access_key_detection(self) -> None:
        detector = SecretDetector()
        content = "aws_access_key = 'AKIAIOSFODNN7EXAMPLE'"
        issues = detector.scan_file(Path("config.py"), content)
        assert len(issues) > 0
        assert any(i.category == IssueCategory.SECRETS for i in issues)
        assert any(i.severity == Severity.CRITICAL for i in issues)

    def test_private_key_detection(self) -> None:
        detector = SecretDetector()
        content = "key_data = '-----BEGIN RSA PRIVATE KEY-----\nMIIEp...'"
        issues = detector.scan_file(Path("config.py"), content)
        assert len(issues) > 0

    def test_no_false_positive_in_example_file(self) -> None:
        detector = SecretDetector()
        content = "ANTHROPIC_API_KEY = 'sk-ant-your-key-here'"
        issues = detector.scan_file(Path(".env.example"), content)
        assert len(issues) == 0

    def test_database_url_with_creds(self) -> None:
        detector = SecretDetector()
        content = 'DATABASE_URL = "postgresql://admin:supersecret123@db.example.com/prod"'
        issues = detector.scan_file(Path("settings.py"), content)
        assert len(issues) > 0

    def test_clean_file(self) -> None:
        detector = SecretDetector()
        content = """
import os

def get_database_url():
    return os.environ["DATABASE_URL"]

def get_api_key():
    return os.environ["API_KEY"]
"""
        issues = detector.scan_file(Path("config.py"), content)
        assert len(issues) == 0

    def test_redaction_in_snippet(self) -> None:
        detector = SecretDetector()
        content = "key = 'AKIAIOSFODNN7EXAMPLE'"
        issues = detector.scan_file(Path("config.py"), content)
        for issue in issues:
            if issue.category == IssueCategory.SECRETS:
                assert "REDACTED" in issue.location.snippet


# ---------------------------------------------------------------------------
# File profile tests
# ---------------------------------------------------------------------------


class TestFileProfile:
    def test_hash_deterministic(self) -> None:
        content = b"hello world"
        h1 = FileProfile.compute_hash(content)
        h2 = FileProfile.compute_hash(content)
        assert h1 == h2
        assert len(h1) == 64  # SHA-256 hex

    def test_hash_unique_for_different_content(self) -> None:
        h1 = FileProfile.compute_hash(b"content1")
        h2 = FileProfile.compute_hash(b"content2")
        assert h1 != h2
