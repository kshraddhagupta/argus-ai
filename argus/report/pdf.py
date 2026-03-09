"""Argus — PDF export via Playwright.

Renders the HTML report to a pixel-perfect PDF using a headless Chromium instance.
Falls back gracefully if Playwright is not installed.
"""

from __future__ import annotations

from pathlib import Path

import structlog

_log = structlog.get_logger("argus.pdf")


async def export_pdf(html_path: Path, output_path: Path | None = None) -> Path | None:
    """Convert an HTML report to PDF using Playwright headless Chromium.

    Args:
        html_path: Path to the HTML report file.
        output_path: Desired PDF output path. Defaults to same dir as HTML.

    Returns:
        Path to the generated PDF file, or None if export failed.
    """
    if output_path is None:
        output_path = html_path.with_suffix(".pdf")

    try:
        from playwright.async_api import async_playwright  # noqa: PLC0415
    except ImportError:
        _log.warning("pdf.playwright_not_installed", hint="pip install playwright && playwright install chromium")
        return None

    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(
                args=["--no-sandbox", "--disable-setuid-sandbox"]
            )
            page = await browser.new_page()
            await page.goto(f"file://{html_path.resolve()}", wait_until="networkidle")
            # Force dark theme off for clean PDF printing.
            await page.evaluate("document.documentElement.setAttribute('data-theme', 'light')")
            await page.pdf(
                path=str(output_path),
                format="A4",
                print_background=True,
                margin={"top": "20mm", "bottom": "20mm", "left": "15mm", "right": "15mm"},
            )
            await browser.close()
        _log.info("pdf.exported", path=str(output_path))
        return output_path
    except Exception as exc:  # noqa: BLE001
        _log.error("pdf.export_failed", error=str(exc))
        return None
