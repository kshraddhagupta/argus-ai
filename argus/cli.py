"""Argus — CLI entry point.

The ``argus`` command scans a repository and produces an AI-powered
code intelligence report as HTML (and optionally PDF).

Usage:
    argus scan                          # Use ARGUS_REPO_PATH env var
    argus scan --repo /path/to/repo
    argus scan --repo . --no-pdf
    argus scan --repo . --scope file-by-file
"""

from __future__ import annotations

import asyncio
import sys
import webbrowser
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from argus.models import ScanScope
from argus.otel.telemetry import configure_otel, configure_structured_logging
from argus.report.pdf import export_pdf
from argus.report.renderer import ReportRenderer
from argus.scanner import ArgusScanner
from argus.settings import load_settings

_console = Console()


def _print_banner() -> None:
    """Print the Argus ASCII art banner."""
    banner = Text()
    banner.append("\n")
    banner.append("    ███████╗", style="bold cyan")
    banner.append("                         \n")
    banner.append("   ██╔═══██╗", style="bold cyan")
    banner.append(" Argus", style="bold white")
    banner.append(" v1.0.0\n")
    banner.append("   ███████╔╝", style="bold cyan")
    banner.append(" All-Seeing Code Intelligence\n", style="dim white")
    banner.append("   ██╔══██╗ ", style="bold cyan")
    banner.append(" Powered by Anthropic Claude\n", style="dim white")
    banner.append("   ███████╔╝", style="bold cyan")
    banner.append(" github.com/argus-ai\n")
    banner.append("   ╚══════╝ ", style="bold cyan")
    banner.append("\n")
    _console.print(Panel(banner, border_style="cyan", padding=(0, 2)))


@click.group()
@click.version_option(version="1.0.0", prog_name="argus")
def main() -> None:
    """🔭 Argus — AI-powered code intelligence platform."""


@main.command()
@click.option(
    "--repo",
    "-r",
    default="",
    envvar="ARGUS_REPO_PATH",
    help="Path to the repository to scan (also: ARGUS_REPO_PATH or REPO_PATH env var)",
    metavar="PATH",
)
@click.option(
    "--output",
    "-o",
    default="./argus-reports",
    help="Output directory for reports",
    metavar="DIR",
)
@click.option(
    "--scope",
    "-s",
    default="entire_repo",
    type=click.Choice(["entire_repo", "file_by_file", "directory", "configurable"]),
    help="Scan scope mode",
)
@click.option("--no-pdf", is_flag=True, default=False, help="Skip PDF export")
@click.option("--no-browser", is_flag=True, default=False, help="Do not auto-open report in browser")
@click.option("--no-ai", is_flag=True, default=False, help="Disable AI analysis (saves API cost)")
@click.option("--no-cache", is_flag=True, default=False, help="Disable result caching")
@click.option("--no-sast", is_flag=True, default=False, help="Disable SAST scanning")
@click.option(
    "--model",
    default="claude-sonnet-4-6",
    help="Anthropic model to use",
    envvar="ARGUS_AI_MODEL",
)
@click.option(
    "--log-level",
    default="WARNING",
    type=click.Choice(["DEBUG", "INFO", "WARNING", "ERROR"]),
    help="Log verbosity",
)
@click.option(
    "--api-key",
    default="",
    envvar="ANTHROPIC_API_KEY",
    help="Anthropic API key (also: ANTHROPIC_API_KEY env var)",
    hide_input=True,
)
def scan(
    repo: str,
    output: str,
    scope: str,
    no_pdf: bool,
    no_browser: bool,
    no_ai: bool,
    no_cache: bool,
    no_sast: bool,
    model: str,
    log_level: str,
    api_key: str,
) -> None:
    """Scan a repository and generate an AI-powered code intelligence report."""
    _print_banner()
    configure_structured_logging(log_level)

    # Build settings, merging CLI overrides.
    # Only pass repo_path / api_key if explicitly provided via CLI flag —
    # otherwise leave them unset so pydantic-settings reads from .env.
    overrides: dict = dict(
        output_dir=output,
        scan_scope=ScanScope(scope),
        pdf_export=not no_pdf,
        open_browser=not no_browser,
        enable_ai_analysis=not no_ai,
        enable_cache=not no_cache,
        enable_sast=not no_sast,
        ai_model=model,
    )
    if repo:
        overrides["repo_path"] = repo
    if api_key:
        overrides["anthropic_api_key"] = api_key

    try:
        settings = load_settings(**overrides)
    except Exception as exc:
        _console.print(f"[red]✗ Configuration error:[/red] {exc}")
        sys.exit(2)

    if not settings.repo_path:
        _console.print(
            "[red]✗ Repository path not set.[/red]\n"
            "Use --repo /path/to/repo or set ARGUS_REPO_PATH / REPO_PATH env var."
        )
        sys.exit(2)

    if settings.enable_ai_analysis and not settings.anthropic_api_key:
        _console.print(
            "[yellow]⚠ ANTHROPIC_API_KEY not set. AI analysis disabled.[/yellow]\n"
            "Set the ANTHROPIC_API_KEY environment variable to enable AI-powered analysis."
        )
        settings = load_settings(
            **{**settings.model_dump(), "enable_ai_analysis": False, "enable_threat_model": False}
        )

    # Configure OTEL.
    configure_otel(
        service_name=settings.otel_service_name,
        endpoint=settings.otel_endpoint,
        enabled=settings.otel_enabled,
    )

    # Run the scan.
    exit_code = asyncio.run(_run_scan(settings))
    sys.exit(exit_code)


async def _run_scan(settings: "ArgusSettings") -> int:  # type: ignore[name-defined]  # noqa: F821
    """Async scan pipeline.

    Returns:
        Exit code: 0=clean, 1=warnings, 2=critical.
    """
    from argus.settings import ArgusSettings  # noqa: PLC0415

    scanner = ArgusScanner(settings)
    result = await scanner.run()

    # Render HTML report.
    renderer = ReportRenderer()
    html_path = renderer.write(result, settings.output_path, settings.report_title)
    _console.print(f"\n[bold green]✓[/bold green] HTML report: [cyan]{html_path}[/cyan]")

    # PDF export.
    if settings.pdf_export:
        _console.print("[dim]Generating PDF...[/dim]", end="")
        pdf_path = await export_pdf(html_path)
        if pdf_path:
            _console.print(f"\r[bold green]✓[/bold green] PDF report:  [cyan]{pdf_path}[/cyan]")
        else:
            _console.print(
                "\r[yellow]⚠[/yellow] PDF export skipped "
                "(run: playwright install chromium)"
            )

    # Open in browser.
    if settings.open_browser:
        webbrowser.open(f"file://{html_path.resolve()}")

    # Print final status.
    sev = result.severity_summary
    _console.print(
        f"\n[bold]Repo Health Score: [{'green' if result.health_score >= 80 else 'yellow' if result.health_score >= 60 else 'red'}]{result.health_score}/100[/]\n"
    )

    # Exit code logic.
    if settings.fail_on_critical and sev.get("critical", 0) > 0:
        _console.print("[red bold]✗ CRITICAL issues found. Exit code 2.[/red bold]")
        return 2
    if settings.fail_on_high and sev.get("high", 0) > 0:
        _console.print("[yellow]⚠ HIGH issues found. Exit code 1.[/yellow]")
        return 1
    return 0


@main.command()
def version() -> None:
    """Show Argus version information."""
    _console.print("[bold cyan]Argus[/bold cyan] v1.0.0 — AI-powered Code Intelligence Platform")
    _console.print("Powered by Anthropic Claude | Built with Poetry + Python 3.11+")


if __name__ == "__main__":
    main()