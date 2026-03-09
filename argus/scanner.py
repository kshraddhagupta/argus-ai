"""Argus — Core scan orchestrator.

Coordinates file discovery, language detection, secret scanning,
SAST, AI analysis, and result aggregation. Fully async with OTEL tracing.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from datetime import datetime
from pathlib import Path

import aiofiles
import structlog
from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)

from argus.ai.engine import AIAnalysisEngine
from argus.analyzers.detector import LanguageDetector
from argus.analyzers.secrets import SecretDetector
from argus.models import (
    FileAnalysisResult,
    FileProfile,
    Language,
    RepoAnalysisResult,
    RepoProfile,
    ScanScope,
)
from argus.otel.telemetry import span, traced
from argus.settings import ArgusSettings

_log = structlog.get_logger("argus.scanner")
_console = Console()

# Files always excluded regardless of user config.
_ALWAYS_EXCLUDE = frozenset([
    ".git", "__pycache__", ".mypy_cache", ".ruff_cache",
    ".pytest_cache", "node_modules", ".next", "dist", "build",
    "vendor", ".venv", "venv", "env", ".env",
])


class ArgusScanner:
    """Top-level scan orchestrator."""

    def __init__(self, settings: ArgusSettings) -> None:
        self._settings = settings
        self._root = Path(settings.repo_path)
        self._detector = LanguageDetector(self._root)
        self._secrets = SecretDetector()
        self._ai: AIAnalysisEngine | None = None
        self._cache: dict[str, FileAnalysisResult] = {}

        if settings.enable_ai_analysis and settings.anthropic_api_key:
            self._ai = AIAnalysisEngine(
                api_key=settings.anthropic_api_key,
                model=settings.ai_model,
                max_concurrent=settings.max_concurrent_ai_calls,
                max_file_tokens=settings.max_file_tokens,
                timeout=settings.ai_timeout_seconds,
            )

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    @traced("scanner.run")
    async def run(self) -> RepoAnalysisResult:
        """Execute the full scan pipeline.

        Returns:
            Complete RepoAnalysisResult ready for reporting.
        """
        scan_id = uuid.uuid4().hex[:12].upper()
        started_at = datetime.utcnow()

        _console.print(f"\n[bold cyan]🔭 Argus[/bold cyan] — Scan ID: [yellow]{scan_id}[/yellow]")
        _console.print(f"[dim]Repository:[/dim] {self._root}\n")

        with span("scanner.discover_files", attributes={"repo": str(self._root)}):
            all_files = self._discover_files()

        _console.print(f"[green]✓[/green] Discovered [bold]{len(all_files)}[/bold] files")

        # Detect repo profile.
        with span("scanner.detect_profile"):
            repo_profile = await self._build_repo_profile(all_files)

        _console.print(
            f"[green]✓[/green] Detected: [bold]{repo_profile.primary_language.value}[/bold] "
            f"/ frameworks: {[f.value for f in repo_profile.detected_frameworks]}"
        )

        # Load cache.
        if self._settings.enable_cache:
            self._load_cache()

        # Scan all files.
        file_results = await self._scan_all_files(all_files, repo_profile)

        # Aggregate all issues.
        all_issues = [issue for result in file_results for issue in result.issues]

        # Check missing files.
        infra_flags = self._detector.detect_infrastructure(all_files)
        missing_files = self._detector.compute_missing_files(infra_flags)

        # AI repo-level summary.
        exec_summary = ""
        recommendations: list[str] = []
        if self._ai:
            _console.print("\n[bold yellow]🤖 Generating AI executive summary...[/bold yellow]")
            exec_summary, recommendations = await self._ai.generate_repo_summary(
                repo_profile, all_issues, len(file_results)
            )

        # AI threat model.
        threat_model = None
        if self._ai and self._settings.enable_threat_model:
            _console.print("[bold yellow]🛡  Generating security threat model...[/bold yellow]")
            critical_issues = [i for i in all_issues if i.severity.value in ("critical", "high")]
            threat_model = await self._ai.generate_threat_model(repo_profile, critical_issues)

        # Save cache.
        if self._settings.enable_cache:
            self._save_cache()

        completed_at = datetime.utcnow()
        duration_ms = (completed_at - started_at).total_seconds() * 1000

        result = RepoAnalysisResult(
            scan_id=scan_id,
            repo_profile=repo_profile,
            file_results=file_results,
            all_issues=all_issues,
            ai_executive_summary=exec_summary,
            ai_recommendations=recommendations,
            threat_model=threat_model,
            missing_files=missing_files,
            scan_started_at=started_at,
            scan_completed_at=completed_at,
            total_scan_duration_ms=duration_ms,
            metadata={
                "argus_version": "1.0.0",
                "model": self._settings.ai_model,
                "cached_files": sum(1 for r in file_results if r.cached),
            },
        )

        self._print_summary(result)
        return result

    # ------------------------------------------------------------------
    # File discovery
    # ------------------------------------------------------------------

    def _discover_files(self) -> list[Path]:
        """Walk the repo and return scannable files."""
        exclude = set(self._settings.exclude_patterns) | _ALWAYS_EXCLUDE
        max_bytes = self._settings.max_file_size_kb * 1024

        files: list[Path] = []
        for path in self._root.rglob("*"):
            if not path.is_file():
                continue
            # Check excluded directories in path components.
            if any(part in exclude for part in path.parts):
                continue
            # Check excluded patterns.
            if any(path.match(pat) for pat in exclude if "*" in pat):
                continue
            # Size limit.
            try:
                if path.stat().st_size > max_bytes:
                    _log.debug("scanner.skip_large_file", path=str(path))
                    continue
            except OSError:
                continue
            # Only scan known-language files.
            if self._detector.detect_file_language(path) != Language.UNKNOWN:
                files.append(path)

        return sorted(files)

    # ------------------------------------------------------------------
    # Repo profile
    # ------------------------------------------------------------------

    async def _build_repo_profile(self, files: list[Path]) -> RepoProfile:
        """Construct the RepoProfile from detected file characteristics."""
        primary, all_langs = self._detector.detect_repo_languages(files)
        frameworks = self._detector.detect_frameworks(files)
        infra = self._detector.detect_infrastructure(files)

        # Try to get git info.
        git_branch = None
        git_commit = None
        try:
            import git  # type: ignore[import]
            repo = git.Repo(self._root, search_parent_directories=True)
            git_branch = repo.active_branch.name
            git_commit = repo.head.commit.hexsha[:8]
        except Exception:  # noqa: BLE001
            pass

        return RepoProfile(
            root_path=str(self._root),
            primary_language=primary,
            detected_languages=all_langs,
            detected_frameworks=frameworks,
            git_branch=git_branch,
            git_commit=git_commit,
            total_files=len(files),
            scanned_files=len(files),
            **infra,
        )

    # ------------------------------------------------------------------
    # File scanning
    # ------------------------------------------------------------------

    async def _scan_all_files(
        self,
        files: list[Path],
        repo_profile: RepoProfile,
    ) -> list[FileAnalysisResult]:
        """Scan all files with progress display."""
        results: list[FileAnalysisResult] = []

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=40),
            MofNCompleteColumn(),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            console=_console,
            transient=True,
        ) as progress:
            task = progress.add_task("[cyan]Scanning files...", total=len(files))

            # Batch into chunks to control concurrency.
            batch_size = max(1, self._settings.max_concurrent_ai_calls * 2)
            for i in range(0, len(files), batch_size):
                batch = files[i : i + batch_size]
                batch_tasks = [
                    self._scan_single_file(f, repo_profile) for f in batch
                ]
                batch_results = await asyncio.gather(*batch_tasks, return_exceptions=True)

                for file_path, result in zip(batch, batch_results):
                    if isinstance(result, Exception):
                        _log.error("scanner.file_error", file=str(file_path), error=str(result))
                    else:
                        results.append(result)
                    progress.advance(task)

        return results

    async def _scan_single_file(
        self,
        file_path: Path,
        repo_profile: RepoProfile,
    ) -> FileAnalysisResult:
        """Scan a single file: detect, hash, secret-scan, AI-analyze."""
        t0 = time.monotonic()

        # Read content.
        try:
            async with aiofiles.open(file_path, encoding="utf-8", errors="replace") as fh:
                content = await fh.read()
        except OSError as exc:
            _log.warning("scanner.read_error", file=str(file_path), error=str(exc))
            content = ""

        raw_bytes = content.encode("utf-8")
        file_hash = FileProfile.compute_hash(raw_bytes)
        language = self._detector.detect_file_language(file_path)
        is_test = self._detector.is_test_file(file_path)
        is_generated = self._detector.is_generated_file(file_path)

        profile = FileProfile(
            path=str(file_path.relative_to(self._root)),
            language=language,
            frameworks=repo_profile.detected_frameworks,
            file_hash=file_hash,
            line_count=content.count("\n") + 1,
            size_bytes=len(raw_bytes),
            is_test_file=is_test,
            is_generated=is_generated,
        )

        # Check cache.
        if self._settings.enable_cache and file_hash in self._cache:
            cached = self._cache[file_hash]
            cached.cached = True
            _log.debug("scanner.cache_hit", file=str(file_path))
            return cached

        # Skip generated files for AI analysis (still run secrets scan).
        issues = []

        # Secret detection.
        if self._settings.enable_secret_detection:
            secret_issues = self._secrets.scan_file(file_path, content)
            issues.extend(secret_issues)

        # AI analysis.
        ai_summary = ""
        if self._ai and not is_generated and content.strip():
            file_issues, ai_summary = await self._ai.analyze_file(
                file_path,
                content,
                language,
                repo_profile.detected_frameworks,
            )
            issues.extend(file_issues)

        duration_ms = (time.monotonic() - t0) * 1000

        result = FileAnalysisResult(
            profile=profile,
            issues=issues,
            ai_summary=ai_summary,
            scan_duration_ms=duration_ms,
            cached=False,
        )

        # Store in cache.
        if self._settings.enable_cache:
            self._cache[file_hash] = result

        return result

    # ------------------------------------------------------------------
    # Cache management
    # ------------------------------------------------------------------

    def _cache_file_path(self) -> Path:
        cache_dir = self._settings.cache_path
        cache_dir.mkdir(parents=True, exist_ok=True)
        return cache_dir / "argus_cache.json"

    def _load_cache(self) -> None:
        cache_path = self._cache_file_path()
        if not cache_path.exists():
            return
        try:
            data = json.loads(cache_path.read_text())
            for file_hash, raw in data.items():
                self._cache[file_hash] = FileAnalysisResult.model_validate(raw)
            _log.info("scanner.cache_loaded", entries=len(self._cache))
        except Exception as exc:  # noqa: BLE001
            _log.warning("scanner.cache_load_failed", error=str(exc))

    def _save_cache(self) -> None:
        cache_path = self._cache_file_path()
        try:
            data = {k: v.model_dump(mode="json") for k, v in self._cache.items()}
            cache_path.write_text(json.dumps(data, indent=2, default=str))
            _log.info("scanner.cache_saved", entries=len(self._cache))
        except Exception as exc:  # noqa: BLE001
            _log.warning("scanner.cache_save_failed", error=str(exc))

    # ------------------------------------------------------------------
    # Summary display
    # ------------------------------------------------------------------

    def _print_summary(self, result: RepoAnalysisResult) -> None:
        """Print a Rich summary table to the console."""
        from rich.table import Table

        _console.print("\n")
        table = Table(title="📊 Argus Scan Summary", show_header=True, header_style="bold magenta")
        table.add_column("Metric", style="dim")
        table.add_column("Value", justify="right")

        table.add_row("Scan ID", result.scan_id)
        table.add_row("Files Scanned", str(result.repo_profile.scanned_files))
        table.add_row("Total Issues", str(len(result.all_issues)))
        table.add_row("[red]Critical[/red]", str(result.severity_summary.get("critical", 0)))
        table.add_row("[orange1]High[/orange1]", str(result.severity_summary.get("high", 0)))
        table.add_row("[yellow]Medium[/yellow]", str(result.severity_summary.get("medium", 0)))
        table.add_row("[green]Low[/green]", str(result.severity_summary.get("low", 0)))
        table.add_row("Health Score", f"{result.health_score}/100")
        table.add_row(
            "Duration",
            f"{result.total_scan_duration_ms / 1000:.1f}s",
        )

        _console.print(table)
