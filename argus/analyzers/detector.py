"""Argus — Language and framework auto-detection.

Detects the primary language(s) and framework(s) in a repository
by examining file extensions, directory structure, and key config files.
Drives context-switching for the AI analysis prompts.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import structlog

from argus.models import Framework, Language

_log = structlog.get_logger("argus.detector")

# ---------------------------------------------------------------------------
# Extension → Language mapping
# ---------------------------------------------------------------------------

_EXT_TO_LANG: dict[str, Language] = {
    ".py": Language.PYTHON,
    ".pyw": Language.PYTHON,
    ".js": Language.JAVASCRIPT,
    ".jsx": Language.JAVASCRIPT,
    ".mjs": Language.JAVASCRIPT,
    ".cjs": Language.JAVASCRIPT,
    ".ts": Language.TYPESCRIPT,
    ".tsx": Language.TYPESCRIPT,
    ".go": Language.GO,
    ".rb": Language.RUBY,
    ".erb": Language.RUBY,
    ".rake": Language.RUBY,
    ".cs": Language.CSHARP,
    ".kt": Language.KOTLIN,
    ".kts": Language.KOTLIN,
    ".java": Language.JAVA,
}

# ---------------------------------------------------------------------------
# Framework detection rules
# Each entry: (Framework, filename_markers, content_markers)
# Detection requires a matching config file AND content marker inside it.
# ---------------------------------------------------------------------------

_FRAMEWORK_RULES: list[tuple[Framework, list[str], list[str]]] = [
    (Framework.DJANGO,  ["requirements.txt", "pyproject.toml", "setup.cfg", "Pipfile", "manage.py"], ["django"]),
    (Framework.FASTAPI, ["requirements.txt", "pyproject.toml", "setup.cfg", "Pipfile"], ["fastapi"]),
    (Framework.FLASK,   ["requirements.txt", "pyproject.toml", "setup.cfg", "Pipfile"], ["flask"]),
    (Framework.REACT,   ["package.json"], ["\"react\""]),
    (Framework.NEXT_JS, ["package.json", "next.config.js", "next.config.ts", "next.config.mjs"], ["next"]),
    (Framework.VUE,     ["package.json"], ["\"vue\""]),
    (Framework.ANGULAR, ["package.json", "angular.json"], ["@angular/core"]),
    (Framework.EXPRESS, ["package.json"], ["\"express\""]),
    (Framework.NODE,    ["package.json"], []),
    (Framework.GIN,     ["go.mod"], ["gin-gonic/gin"]),
    (Framework.ECHO,    ["go.mod"], ["labstack/echo"]),
    (Framework.FIBER,   ["go.mod"], ["gofiber/fiber"]),
    (Framework.SPRING,  ["pom.xml", "build.gradle", "build.gradle.kts"], ["springframework"]),
    (Framework.ANDROID, ["AndroidManifest.xml", "build.gradle"], ["android"]),
    (Framework.RAILS,   ["Gemfile"], ["rails"]),
    (Framework.SINATRA, ["Gemfile"], ["sinatra"]),
    (Framework.ASP_NET, ["*.csproj"], ["Microsoft.AspNetCore"]),
    (Framework.DOTNET,  ["*.csproj", "*.sln"], ["Microsoft.NET.Sdk"]),
    # Go — AWS SDK
    (Framework.AWS_SDK, ["go.mod", "requirements.txt", "pyproject.toml", "package.json"], ["aws-sdk", "aws/aws-sdk-go", "boto3", "boto", "@aws-sdk"]),
]

# ---------------------------------------------------------------------------
# Key infrastructure files to detect
# ---------------------------------------------------------------------------

_INFRA_FILES: dict[str, str] = {
    ".gitignore": "has_gitignore",
    ".env.example": "has_env_example",
    ".env.sample": "has_env_example",
    "Dockerfile": "has_dockerfile",
    "docker-compose.yml": "has_dockerfile",
    "docker-compose.yaml": "has_dockerfile",
    ".github/workflows": "has_ci_config",
    ".gitlab-ci.yml": "has_ci_config",
    "Jenkinsfile": "has_ci_config",
    ".circleci": "has_ci_config",
    "README.md": "has_readme",
    "README.rst": "has_readme",
    "LICENSE": "has_license",
    "LICENSE.md": "has_license",
    "poetry.lock": "has_lock_file",
    "package-lock.json": "has_lock_file",
    "yarn.lock": "has_lock_file",
    "go.sum": "has_lock_file",
    "Gemfile.lock": "has_lock_file",
}

# Test directory/file patterns
_TEST_PATTERNS = re.compile(
    r"(test[s]?/|spec/|__tests__/|test_.*\.py|.*_test\.py|.*\.test\.[jt]sx?|.*\.spec\.[jt]sx?|"
    r".*_test\.go|.*Test\.java|.*Tests\.cs|.*Spec\.rb)",
    re.IGNORECASE,
)


class LanguageDetector:
    """Detects languages, frameworks, and infrastructure characteristics of a repo."""

    def __init__(self, root: Path) -> None:
        self._root = root

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def detect_file_language(self, path: Path) -> Language:
        """Return the Language for a single file based on extension."""
        return _EXT_TO_LANG.get(path.suffix.lower(), Language.UNKNOWN)

    def detect_repo_languages(self, files: list[Path]) -> tuple[Language, list[Language]]:
        """Detect primary and all languages present in the repo.

        Args:
            files: All scanned file paths.

        Returns:
            (primary_language, all_detected_languages)
        """
        counter: Counter[Language] = Counter()
        for f in files:
            lang = self.detect_file_language(f)
            if lang != Language.UNKNOWN:
                counter[lang] += 1

        if not counter:
            return Language.UNKNOWN, []

        primary = counter.most_common(1)[0][0]
        all_langs = [lang for lang, _ in counter.most_common()]
        _log.info("detector.languages", primary=primary.value, all=[l.value for l in all_langs])
        return primary, all_langs

    def detect_frameworks(self, files: list[Path]) -> list[Framework]:
        """Detect frameworks by checking actual dependency and config files only."""
        import fnmatch

        _CONFIG_FILENAMES = {
            "go.mod", "package.json", "requirements.txt", "pyproject.toml",
            "setup.cfg", "setup.py", "Pipfile", "manage.py", "Gemfile",
            "pom.xml", "build.gradle", "build.gradle.kts", "angular.json",
            "AndroidManifest.xml", "next.config.js", "next.config.ts", "next.config.mjs",
        }
        _CONFIG_SUFFIXES = {".csproj", ".sln"}

        file_contents: dict[str, str] = {}
        file_names: set[str] = set()

        for f in files:
            file_names.add(f.name)
            if f.name in _CONFIG_FILENAMES or f.suffix in _CONFIG_SUFFIXES:
                try:
                    file_contents[f.name] = f.read_bytes()[:8192].decode("utf-8", errors="ignore").lower()
                except (OSError, PermissionError):
                    continue

        detected: list[Framework] = []

        for framework, filename_markers, content_markers in _FRAMEWORK_RULES:
            matched_files: list[str] = []
            for marker in filename_markers:
                if "*" in marker:
                    matched_files.extend(n for n in file_names if fnmatch.fnmatch(n, marker))
                elif marker in file_names:
                    matched_files.append(marker)

            if not matched_files:
                continue

            if not content_markers:
                detected.append(framework)
                continue

            for fname in matched_files:
                if any(m.lower() in file_contents.get(fname, "") for m in content_markers):
                    detected.append(framework)
                    break

        return detected

    def detect_infrastructure(self, files: list[Path]) -> dict[str, bool]:
        """Detect presence of key infrastructure files.

        Args:
            files: All scanned file paths.

        Returns:
            Dict of boolean flags, e.g. {"has_gitignore": True, ...}
        """
        flags: dict[str, bool] = {
            "has_gitignore": False,
            "has_env_example": False,
            "has_dockerfile": False,
            "has_ci_config": False,
            "has_tests": False,
            "has_lock_file": False,
            "has_readme": False,
            "has_license": False,
        }

        all_paths = {str(f.relative_to(self._root)) for f in files}
        all_names = {f.name for f in files}

        for marker, flag in _INFRA_FILES.items():
            if marker in all_names or marker in all_paths:
                flags[flag] = True

        # Test detection.
        for f in files:
            rel = str(f.relative_to(self._root))
            if _TEST_PATTERNS.search(rel):
                flags["has_tests"] = True
                break

        _log.info("detector.infrastructure", **flags)
        return flags

    def is_test_file(self, path: Path) -> bool:
        """Return True if the file appears to be a test file."""
        return bool(_TEST_PATTERNS.search(str(path)))

    def is_generated_file(self, path: Path) -> bool:
        """Return True if the file appears to be auto-generated."""
        generated_markers = [
            "// Code generated",
            "# Code generated",
            "/* auto-generated",
            "// DO NOT EDIT",
            "# DO NOT EDIT",
            "// This file is auto-generated",
        ]
        try:
            header = path.read_bytes()[:512].decode("utf-8", errors="ignore")
            return any(m in header for m in generated_markers)
        except (OSError, PermissionError):
            return False

    def compute_missing_files(self, flags: dict[str, bool]) -> list[str]:
        """Return human-readable list of recommended missing files.

        Args:
            flags: Output of detect_infrastructure().

        Returns:
            List of missing file recommendations.
        """
        missing: list[str] = []
        checks = [
            ("has_gitignore", ".gitignore — prevents committing secrets, build artifacts, and local configs"),
            ("has_env_example", ".env.example — documents required environment variables without exposing secrets"),
            ("has_readme", "README.md — essential project documentation"),
            ("has_license", "LICENSE — defines usage rights and legal protections"),
            ("has_ci_config", "CI/CD configuration (.github/workflows, .gitlab-ci.yml, etc.) — automates testing and deployment"),
            ("has_tests", "Test suite — no test files detected in this repository"),
            ("has_lock_file", "Dependency lock file — ensures reproducible builds"),
        ]
        for flag, message in checks:
            if not flags.get(flag):
                missing.append(message)
        return missing
