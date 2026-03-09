"""Argus — Application settings and configuration.

All settings are sourced from environment variables or .codeaudit.toml.
Follows Google Python Style Guide conventions.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from argus.models import ScanScope


class ArgusSettings(BaseSettings):
    """Central configuration loaded from environment variables.

    All environment variables are prefixed with ARGUS_ except
    ANTHROPIC_API_KEY which uses the standard Anthropic convention.
    """

    model_config = SettingsConfigDict(
        env_prefix="ARGUS_",
        env_file=Path(__file__).parent.parent / ".env",  # always resolves to project root
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ---------------------------------------------------------------------------
    # Core
    # ---------------------------------------------------------------------------
    repo_path: str = Field(
        default="",
        description="Path to the repository to scan (ARGUS_REPO_PATH)",
    )
    anthropic_api_key: str = Field(
        default="",
        alias="ANTHROPIC_API_KEY",
        description="Anthropic API key",
    )
    scan_scope: ScanScope = Field(
        default=ScanScope.ENTIRE_REPO,
        description="Scan scope mode",
    )
    output_dir: str = Field(
        default="./argus-reports",
        description="Directory to write HTML/PDF reports",
    )

    # ---------------------------------------------------------------------------
    # AI / Anthropic
    # ---------------------------------------------------------------------------
    ai_model: str = Field(
        default="claude-sonnet-4-6",
        description="Anthropic model to use for analysis",
    )
    max_concurrent_ai_calls: int = Field(
        default=5,
        ge=1,
        le=20,
        description="Max concurrent Anthropic API calls",
    )
    max_file_tokens: int = Field(
        default=8000,
        description="Max tokens sent per file to AI (truncates large files)",
    )
    ai_timeout_seconds: float = Field(
        default=120.0,
        description="Per-request AI call timeout",
    )

    # ---------------------------------------------------------------------------
    # Scanning
    # ---------------------------------------------------------------------------
    max_file_size_kb: int = Field(
        default=512,
        description="Skip files larger than this (KB)",
    )
    enable_sast: bool = Field(
        default=True,
        description="Enable semgrep SAST scanning",
    )
    enable_secret_detection: bool = Field(
        default=True,
        description="Enable secret/credential detection",
    )
    enable_ai_analysis: bool = Field(
        default=True,
        description="Enable AI-powered analysis (disabling saves API cost)",
    )
    enable_threat_model: bool = Field(
        default=True,
        description="Enable AI security threat modeling",
    )
    enable_cache: bool = Field(
        default=True,
        description="Cache file analysis results by SHA-256 hash",
    )
    cache_dir: str = Field(
        default="~/.argus/cache",
        description="Cache directory path",
    )
    exclude_patterns: list[str] = Field(
        default_factory=lambda: [
            "node_modules",
            ".git",
            "vendor",
            "dist",
            "build",
            ".next",
            "__pycache__",
            "*.min.js",
            "*.lock",
            "poetry.lock",
            "package-lock.json",
            ".venv",
            "venv",
            "env",
            ".mypy_cache",
            ".ruff_cache",
            "coverage",
            ".coverage",
            "*.pyc",
            "*.pyo",
        ],
        description="Glob patterns to exclude from scanning",
    )

    # ---------------------------------------------------------------------------
    # OTEL
    # ---------------------------------------------------------------------------
    otel_enabled: bool = Field(default=False, description="Enable OpenTelemetry tracing")
    otel_endpoint: str = Field(
        default="http://localhost:4317",
        description="OTLP gRPC endpoint for traces",
    )
    otel_service_name: str = Field(default="argus", description="OTEL service name")

    # ---------------------------------------------------------------------------
    # Report
    # ---------------------------------------------------------------------------
    report_title: str = Field(default="Argus Code Intelligence Report")
    open_browser: bool = Field(
        default=True,
        description="Auto-open report in browser after scan",
    )
    pdf_export: bool = Field(
        default=True,
        description="Generate PDF alongside HTML report",
    )

    # ---------------------------------------------------------------------------
    # Exit codes
    # ---------------------------------------------------------------------------
    fail_on_critical: bool = Field(
        default=True,
        description="Exit code 2 if any CRITICAL issues found",
    )
    fail_on_high: bool = Field(
        default=False,
        description="Exit code 1 if any HIGH issues found",
    )

    @field_validator("repo_path", mode="before")
    @classmethod
    def resolve_repo_path(cls, v: Any) -> str:
        """Resolve and validate the repository path."""
        if not v:
            # Fall back to REPO_PATH env var (without prefix) for convenience.
            v = os.environ.get("REPO_PATH", "")
        if v:
            resolved = Path(v).expanduser().resolve()
            if not resolved.exists():
                raise ValueError(f"Repository path does not exist: {resolved}")
            return str(resolved)
        return v

    @field_validator("anthropic_api_key", mode="before")
    @classmethod
    def validate_api_key(cls, v: Any) -> str:
        """Allow ANTHROPIC_API_KEY without prefix."""
        if not v:
            v = os.environ.get("ANTHROPIC_API_KEY", "")
        return str(v) if v else ""

    @property
    def cache_path(self) -> Path:
        """Resolved cache directory."""
        return Path(self.cache_dir).expanduser().resolve()

    @property
    def output_path(self) -> Path:
        """Resolved output directory."""
        return Path(self.output_dir).expanduser().resolve()


def load_settings(**overrides: Any) -> ArgusSettings:
    """Load settings with optional programmatic overrides."""
    return ArgusSettings(**overrides)