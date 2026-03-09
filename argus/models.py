"""Argus — Core data models and types.

All domain models following Google Python Style Guide.
Pydantic v2 for validation and serialization.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, computed_field


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------


class Severity(str, Enum):
    """Issue severity levels aligned with CVSS/OWASP conventions."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class IssueCategory(str, Enum):
    """Top-level issue category taxonomy."""

    SECURITY = "security"
    SAST = "sast"
    CODE_QUALITY = "code_quality"
    STYLE = "style"
    DOCUMENTATION = "documentation"
    TESTING = "testing"
    SECRETS = "secrets"
    DEPENDENCIES = "dependencies"
    CONFIGURATION = "configuration"
    ARCHITECTURE = "architecture"


class ScanScope(str, Enum):
    """Scan scope modes."""

    ENTIRE_REPO = "entire_repo"
    FILE_BY_FILE = "file_by_file"
    DIRECTORY = "directory"
    CONFIGURABLE = "configurable"


class Language(str, Enum):
    """Supported programming languages."""

    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    GO = "go"
    RUBY = "ruby"
    CSHARP = "csharp"
    KOTLIN = "kotlin"
    JAVA = "java"
    UNKNOWN = "unknown"


class Framework(str, Enum):
    """Detected framework/runtime context."""

    # Python
    DJANGO = "django"
    FASTAPI = "fastapi"
    FLASK = "flask"
    # JS / TS
    REACT = "react"
    NEXT_JS = "nextjs"
    VUE = "vue"
    ANGULAR = "angular"
    NODE = "node"
    EXPRESS = "express"
    # Go
    GIN = "gin"
    ECHO = "echo"
    FIBER = "fiber"
    # Java / Kotlin
    SPRING = "spring"
    ANDROID = "android"
    # Ruby
    RAILS = "rails"
    SINATRA = "sinatra"
    # C#
    DOTNET = "dotnet"
    AWS_SDK = "aws_sdk"
    ASP_NET = "aspnet"
    # Generic
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# OWASP / CWE mappings
# ---------------------------------------------------------------------------


class ComplianceMapping(BaseModel):
    """Maps an issue to compliance frameworks."""

    owasp: list[str] = Field(default_factory=list, description="OWASP Top 10 IDs, e.g. A01:2021")
    cwe: list[str] = Field(default_factory=list, description="CWE IDs, e.g. CWE-89")
    sans_top25: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Issue models
# ---------------------------------------------------------------------------


class CodeLocation(BaseModel):
    """Precise source location of an issue."""

    file_path: str
    line_start: int = 0
    line_end: int = 0
    column_start: int | None = None
    column_end: int | None = None
    snippet: str = ""


class FixSuggestion(BaseModel):
    """AI-generated fix suggestion with optional diff."""

    description: str
    diff: str | None = None
    before_code: str | None = None
    after_code: str | None = None
    estimated_minutes: int = 5
    confidence: float = Field(ge=0.0, le=1.0, default=0.8)
    breaking_change: bool = False


class Issue(BaseModel):
    """A single discovered issue in the codebase."""

    id: str = Field(description="Unique deterministic issue ID")
    title: str
    description: str
    severity: Severity
    category: IssueCategory
    location: CodeLocation
    fix: FixSuggestion | None = None
    compliance: ComplianceMapping = Field(default_factory=ComplianceMapping)
    tags: list[str] = Field(default_factory=list)
    rule_id: str | None = None
    false_positive_likelihood: float = Field(ge=0.0, le=1.0, default=0.1)

    @computed_field  # type: ignore[misc]
    @property
    def priority_score(self) -> float:
        """Composite priority: severity × (1 - false_positive_likelihood)."""
        severity_weight = {
            Severity.CRITICAL: 10.0,
            Severity.HIGH: 7.0,
            Severity.MEDIUM: 4.0,
            Severity.LOW: 2.0,
            Severity.INFO: 0.5,
        }
        return severity_weight[self.severity] * (1.0 - self.false_positive_likelihood)


# ---------------------------------------------------------------------------
# File analysis
# ---------------------------------------------------------------------------


class FileProfile(BaseModel):
    """Language and framework profile detected for a single file."""

    path: str
    language: Language
    frameworks: list[Framework] = Field(default_factory=list)
    file_hash: str = ""
    line_count: int = 0
    size_bytes: int = 0
    is_test_file: bool = False
    is_config_file: bool = False
    is_generated: bool = False

    @classmethod
    def compute_hash(cls, content: bytes) -> str:
        """SHA-256 hash for cache keying."""
        return hashlib.sha256(content).hexdigest()


class FileAnalysisResult(BaseModel):
    """Full analysis result for one file."""

    profile: FileProfile
    issues: list[Issue] = Field(default_factory=list)
    ai_summary: str = ""
    scan_duration_ms: float = 0.0
    cached: bool = False

    @computed_field  # type: ignore[misc]
    @property
    def issue_counts(self) -> dict[str, int]:
        """Issue counts by severity."""
        counts: dict[str, int] = {s.value: 0 for s in Severity}
        for issue in self.issues:
            counts[issue.severity.value] += 1
        return counts

    @computed_field  # type: ignore[misc]
    @property
    def critical_count(self) -> int:
        return self.issue_counts.get("critical", 0)


# ---------------------------------------------------------------------------
# Repo-level analysis
# ---------------------------------------------------------------------------


class RepoProfile(BaseModel):
    """Detected profile for an entire repository."""

    root_path: str
    primary_language: Language = Language.UNKNOWN
    detected_languages: list[Language] = Field(default_factory=list)
    detected_frameworks: list[Framework] = Field(default_factory=list)
    has_gitignore: bool = False
    has_env_example: bool = False
    has_dockerfile: bool = False
    has_ci_config: bool = False
    has_tests: bool = False
    has_lock_file: bool = False
    has_readme: bool = False
    has_license: bool = False
    git_branch: str | None = None
    git_commit: str | None = None
    total_files: int = 0
    scanned_files: int = 0


class SecurityThreatModel(BaseModel):
    """AI-generated threat model for the repository."""

    attack_surface: list[str] = Field(default_factory=list)
    data_flows: list[str] = Field(default_factory=list)
    trust_boundaries: list[str] = Field(default_factory=list)
    top_threats: list[str] = Field(default_factory=list)
    mitigations: list[str] = Field(default_factory=list)
    overall_risk_level: Severity = Severity.MEDIUM
    narrative: str = ""


class RepoAnalysisResult(BaseModel):
    """Top-level report for an entire repository scan."""

    scan_id: str
    repo_profile: RepoProfile
    file_results: list[FileAnalysisResult] = Field(default_factory=list)
    all_issues: list[Issue] = Field(default_factory=list)
    ai_executive_summary: str = ""
    ai_recommendations: list[str] = Field(default_factory=list)
    threat_model: SecurityThreatModel | None = None
    missing_files: list[str] = Field(default_factory=list)
    scan_started_at: datetime = Field(default_factory=datetime.utcnow)
    scan_completed_at: datetime | None = None
    total_scan_duration_ms: float = 0.0
    metadata: dict[str, Any] = Field(default_factory=dict)

    @computed_field  # type: ignore[misc]
    @property
    def severity_summary(self) -> dict[str, int]:
        counts: dict[str, int] = {s.value: 0 for s in Severity}
        for issue in self.all_issues:
            counts[issue.severity.value] += 1
        return counts

    @computed_field  # type: ignore[misc]
    @property
    def top_priority_issues(self) -> list[Issue]:
        """Top 20 issues by priority score."""
        return sorted(self.all_issues, key=lambda i: i.priority_score, reverse=True)[:20]

    @computed_field  # type: ignore[misc]
    @property
    def health_score(self) -> int:
        """0-100 repo health score. Higher is better."""
        if not self.all_issues:
            return 100
        penalty = sum(
            {
                Severity.CRITICAL: 15,
                Severity.HIGH: 8,
                Severity.MEDIUM: 3,
                Severity.LOW: 1,
                Severity.INFO: 0,
            }[i.severity]
            for i in self.all_issues
        )
        return max(0, 100 - penalty)
