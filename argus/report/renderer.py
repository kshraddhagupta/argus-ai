"""Argus — HTML report renderer.

Generates a stunning, interactive HTML report from scan results.
Dark-mode by default with light-mode toggle, syntax highlighting,
collapsible file tree, severity charts, and PDF export.
"""

from __future__ import annotations

import json
import webbrowser
from datetime import datetime
from pathlib import Path

import structlog
from jinja2 import Environment, BaseLoader

from argus.models import RepoAnalysisResult, Severity

_log = structlog.get_logger("argus.report")

# ---------------------------------------------------------------------------
# HTML template
# ---------------------------------------------------------------------------

_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{ report_title }} — {{ result.scan_id }}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root[data-theme="dark"] {
  --bg-primary: #0a0e1a;
  --bg-secondary: #0f1526;
  --bg-card: #131929;
  --bg-card-hover: #1a2235;
  --border: #1e2d45;
  --border-glow: #2a3f60;
  --text-primary: #e8f0fe;
  --text-secondary: #8ba4c8;
  --text-muted: #4a6080;
  --accent-blue: #4f9cf9;
  --accent-cyan: #22d3ee;
  --accent-purple: #a78bfa;
  --critical: #ff4757;
  --critical-bg: rgba(255,71,87,0.12);
  --high: #ff9f43;
  --high-bg: rgba(255,159,67,0.12);
  --medium: #ffd32a;
  --medium-bg: rgba(255,211,42,0.12);
  --low: #2ed573;
  --low-bg: rgba(46,213,115,0.12);
  --info: #70a1ff;
  --info-bg: rgba(112,161,255,0.12);
  --health-good: #2ed573;
  --health-med: #ffd32a;
  --health-bad: #ff4757;
  --grid-line: rgba(30,45,69,0.5);
  --shadow: 0 4px 24px rgba(0,0,0,0.4);
  --shadow-glow: 0 0 40px rgba(79,156,249,0.08);
}
:root[data-theme="light"] {
  --bg-primary: #f0f4ff;
  --bg-secondary: #e8eeff;
  --bg-card: #ffffff;
  --bg-card-hover: #f7f9ff;
  --border: #d0daf0;
  --border-glow: #b0c4e8;
  --text-primary: #1a2235;
  --text-secondary: #3d5270;
  --text-muted: #7a90b0;
  --accent-blue: #2563eb;
  --accent-cyan: #0891b2;
  --accent-purple: #7c3aed;
  --critical: #dc2626;
  --critical-bg: rgba(220,38,38,0.08);
  --high: #ea580c;
  --high-bg: rgba(234,88,12,0.08);
  --medium: #d97706;
  --medium-bg: rgba(217,119,6,0.08);
  --low: #16a34a;
  --low-bg: rgba(22,163,74,0.08);
  --info: #2563eb;
  --info-bg: rgba(37,99,235,0.08);
  --health-good: #16a34a;
  --health-med: #d97706;
  --health-bad: #dc2626;
  --grid-line: rgba(200,215,240,0.6);
  --shadow: 0 4px 24px rgba(0,0,0,0.08);
  --shadow-glow: 0 0 40px rgba(37,99,235,0.05);
}

*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

html { scroll-behavior: smooth; }

body {
  font-family: 'Space Grotesk', sans-serif;
  background: var(--bg-primary);
  color: var(--text-primary);
  min-height: 100vh;
  line-height: 1.6;
  background-image:
    radial-gradient(ellipse 80% 50% at 50% -20%, rgba(79,156,249,0.06) 0%, transparent 60%),
    linear-gradient(180deg, var(--bg-primary) 0%, var(--bg-primary) 100%);
}

/* ── Layout ───────────────────────────────────────────────────────────── */
.layout { display: grid; grid-template-columns: 280px 1fr; min-height: 100vh; }

/* ── Sidebar ──────────────────────────────────────────────────────────── */
.sidebar {
  background: var(--bg-secondary);
  border-right: 1px solid var(--border);
  padding: 0;
  position: sticky;
  top: 0;
  height: 100vh;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
}
.sidebar-logo {
  padding: 28px 24px 20px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  gap: 12px;
}
.logo-eye {
  width: 40px; height: 40px;
  background: linear-gradient(135deg, var(--accent-blue), var(--accent-purple));
  border-radius: 12px;
  display: flex; align-items: center; justify-content: center;
  font-size: 20px;
  box-shadow: 0 4px 16px rgba(79,156,249,0.3);
}
.logo-text { font-size: 22px; font-weight: 700; letter-spacing: -0.5px; }
.logo-version { font-size: 11px; color: var(--text-muted); margin-top: 1px; }
.sidebar-nav { padding: 16px 12px; flex: 1; }
.nav-section { margin-bottom: 8px; }
.nav-label {
  font-size: 10px; font-weight: 600; letter-spacing: 1.2px;
  text-transform: uppercase; color: var(--text-muted);
  padding: 8px 12px 6px;
}
.nav-item {
  display: flex; align-items: center; gap: 10px;
  padding: 9px 12px; border-radius: 8px;
  color: var(--text-secondary); font-size: 14px; font-weight: 500;
  text-decoration: none; cursor: pointer;
  transition: all 0.15s ease;
  border: 1px solid transparent;
  margin-bottom: 2px;
}
.nav-item:hover { background: var(--bg-card); color: var(--text-primary); border-color: var(--border); }
.nav-item.active { background: rgba(79,156,249,0.1); color: var(--accent-blue); border-color: rgba(79,156,249,0.2); }
.nav-badge {
  margin-left: auto; font-size: 11px; font-weight: 700;
  padding: 2px 7px; border-radius: 20px;
}
.badge-critical { background: var(--critical-bg); color: var(--critical); }
.badge-high { background: var(--high-bg); color: var(--high); }
.badge-medium { background: var(--medium-bg); color: var(--medium); }
.sidebar-footer {
  padding: 16px;
  border-top: 1px solid var(--border);
}
.theme-toggle {
  display: flex; align-items: center; justify-content: space-between;
  padding: 10px 14px; background: var(--bg-card);
  border: 1px solid var(--border); border-radius: 10px;
  cursor: pointer; font-size: 13px; color: var(--text-secondary);
  transition: all 0.15s;
}
.theme-toggle:hover { border-color: var(--accent-blue); color: var(--text-primary); }
.toggle-switch {
  width: 36px; height: 20px; background: var(--border-glow);
  border-radius: 10px; position: relative; transition: background 0.2s;
}
.toggle-switch.on { background: var(--accent-blue); }
.toggle-dot {
  position: absolute; top: 2px; left: 2px;
  width: 16px; height: 16px;
  background: white; border-radius: 50%;
  transition: transform 0.2s;
}
.toggle-switch.on .toggle-dot { transform: translateX(16px); }

/* ── Main content ─────────────────────────────────────────────────────── */
.main { padding: 0; overflow-x: hidden; }

/* ── Sections ─────────────────────────────────────────────────────────── */
.section { padding: 40px 48px; border-bottom: 1px solid var(--border); display: none; }
.section.active { display: block; }

/* ── Hero / Overview ──────────────────────────────────────────────────── */
.hero-header {
  display: flex; align-items: flex-start; justify-content: space-between;
  margin-bottom: 36px; flex-wrap: wrap; gap: 20px;
}
.hero-title { font-size: 32px; font-weight: 700; letter-spacing: -1px; line-height: 1.2; }
.hero-subtitle { color: var(--text-secondary); font-size: 15px; margin-top: 6px; }
.hero-meta { display: flex; flex-direction: column; gap: 6px; align-items: flex-end; }
.meta-tag {
  font-size: 12px; padding: 4px 10px;
  border: 1px solid var(--border); border-radius: 20px;
  color: var(--text-muted); font-family: 'JetBrains Mono', monospace;
}

/* Health Score Ring */
.health-ring-container {
  display: flex; flex-direction: column; align-items: center; gap: 8px;
  padding: 24px; background: var(--bg-card);
  border: 1px solid var(--border); border-radius: 20px;
  min-width: 160px;
}
.health-ring { position: relative; width: 120px; height: 120px; }
.health-ring svg { transform: rotate(-90deg); }
.health-ring-bg { fill: none; stroke: var(--border); stroke-width: 8; }
.health-ring-fill {
  fill: none; stroke-width: 8;
  stroke-linecap: round;
  transition: stroke-dashoffset 1.5s cubic-bezier(0.4,0,0.2,1);
}
.health-ring-text {
  position: absolute; inset: 0;
  display: flex; flex-direction: column;
  align-items: center; justify-content: center;
}
.health-score-num { font-size: 30px; font-weight: 700; line-height: 1; }
.health-score-label { font-size: 11px; color: var(--text-muted); letter-spacing: 0.5px; }
.health-ring-label { font-size: 13px; font-weight: 600; }

/* KPI cards */
.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 32px; }
.kpi-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 16px; padding: 20px 24px;
  display: flex; flex-direction: column; gap: 8px;
  transition: all 0.2s; position: relative; overflow: hidden;
  box-shadow: var(--shadow);
}
.kpi-card::before {
  content: ''; position: absolute; top: 0; left: 0; right: 0; height: 3px;
}
.kpi-critical::before { background: var(--critical); }
.kpi-high::before { background: var(--high); }
.kpi-medium::before { background: var(--medium); }
.kpi-low::before { background: var(--low); }
.kpi-info::before { background: var(--info); }
.kpi-neutral::before { background: var(--accent-blue); }
.kpi-card:hover { border-color: var(--border-glow); transform: translateY(-2px); box-shadow: var(--shadow-glow); }
.kpi-label { font-size: 12px; font-weight: 600; letter-spacing: 0.5px; text-transform: uppercase; color: var(--text-muted); }
.kpi-value { font-size: 36px; font-weight: 700; line-height: 1; letter-spacing: -1px; }
.kpi-sub { font-size: 12px; color: var(--text-secondary); }
.kpi-critical .kpi-value { color: var(--critical); }
.kpi-high .kpi-value { color: var(--high); }
.kpi-medium .kpi-value { color: var(--medium); }
.kpi-low .kpi-value { color: var(--low); }

/* Overview rows */
.overview-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; margin-top: 32px; }
.info-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 16px; padding: 24px; box-shadow: var(--shadow);
}
.info-card h3 {
  font-size: 14px; font-weight: 700; letter-spacing: 0.5px;
  text-transform: uppercase; color: var(--text-muted); margin-bottom: 16px;
  display: flex; align-items: center; gap: 8px;
}
.info-row { display: flex; justify-content: space-between; align-items: center; padding: 8px 0; border-bottom: 1px solid var(--border); font-size: 14px; }
.info-row:last-child { border-bottom: none; }
.info-row-label { color: var(--text-secondary); }
.info-row-value { font-weight: 600; font-family: 'JetBrains Mono', monospace; font-size: 13px; }
.badge { display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; }
.badge-ok { background: var(--low-bg); color: var(--low); }
.badge-warn { background: var(--high-bg); color: var(--high); }
.badge-miss { background: var(--critical-bg); color: var(--critical); }
.lang-chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 4px; }
.lang-chip {
  padding: 3px 10px; background: rgba(79,156,249,0.1);
  border: 1px solid rgba(79,156,249,0.2); border-radius: 4px;
  font-size: 12px; font-weight: 600; color: var(--accent-blue);
  font-family: 'JetBrains Mono', monospace;
}

/* ── Executive Summary ────────────────────────────────────────────────── */
.summary-prose {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 16px; padding: 32px; box-shadow: var(--shadow);
  margin-bottom: 28px; line-height: 1.8; color: var(--text-secondary);
  font-size: 15px; white-space: pre-wrap;
}
.recs-list { display: flex; flex-direction: column; gap: 10px; }
.rec-item {
  display: flex; align-items: flex-start; gap: 14px;
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 12px; padding: 16px 20px;
  transition: all 0.15s;
}
.rec-item:hover { border-color: var(--accent-blue); background: var(--bg-card-hover); }
.rec-num {
  min-width: 28px; height: 28px; background: rgba(79,156,249,0.1);
  border: 1px solid rgba(79,156,249,0.2); border-radius: 8px;
  display: flex; align-items: center; justify-content: center;
  font-size: 12px; font-weight: 700; color: var(--accent-blue);
}
.rec-text { font-size: 14px; line-height: 1.6; }

/* ── Issues ───────────────────────────────────────────────────────────── */
.filters-bar {
  display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 28px; align-items: center;
}
.filter-btn {
  padding: 7px 16px; border-radius: 8px; font-size: 13px; font-weight: 600;
  cursor: pointer; border: 1px solid var(--border); background: var(--bg-card);
  color: var(--text-secondary); transition: all 0.15s; display: flex; align-items: center; gap: 6px;
}
.filter-btn:hover, .filter-btn.active { color: var(--text-primary); border-color: var(--accent-blue); background: rgba(79,156,249,0.08); }
.filter-btn.active-critical { border-color: var(--critical); background: var(--critical-bg); color: var(--critical); }
.filter-btn.active-high { border-color: var(--high); background: var(--high-bg); color: var(--high); }
.filter-btn.active-medium { border-color: var(--medium); background: var(--medium-bg); color: var(--medium); }
.filter-btn.active-low { border-color: var(--low); background: var(--low-bg); color: var(--low); }
.filter-count { font-size: 11px; padding: 1px 6px; border-radius: 4px; background: var(--bg-secondary); }
.search-box {
  margin-left: auto; position: relative;
}
.search-input {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 8px; padding: 8px 12px 8px 36px;
  font-size: 13px; color: var(--text-primary); width: 240px;
  font-family: inherit;
  transition: border-color 0.15s;
}
.search-input:focus { outline: none; border-color: var(--accent-blue); }
.search-icon { position: absolute; left: 11px; top: 50%; transform: translateY(-50%); color: var(--text-muted); font-size: 14px; }

.issues-list { display: flex; flex-direction: column; gap: 8px; }
.issue-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 12px; overflow: hidden;
  transition: all 0.2s; cursor: pointer;
}
.issue-card:hover { border-color: var(--border-glow); box-shadow: var(--shadow); }
.issue-header {
  display: flex; align-items: center; gap: 12px; padding: 16px 20px;
}
.severity-dot {
  width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0;
  box-shadow: 0 0 8px currentColor;
}
.sev-critical { color: var(--critical); background: var(--critical); }
.sev-high { color: var(--high); background: var(--high); }
.sev-medium { color: var(--medium); background: var(--medium); }
.sev-low { color: var(--low); background: var(--low); }
.sev-info { color: var(--info); background: var(--info); }
.issue-title { font-weight: 600; font-size: 14px; flex: 1; }
.issue-meta { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
.severity-badge {
  padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: 700;
  text-transform: uppercase; letter-spacing: 0.5px;
}
.badge-critical-sev { background: var(--critical-bg); color: var(--critical); border: 1px solid rgba(255,71,87,0.2); }
.badge-high-sev { background: var(--high-bg); color: var(--high); border: 1px solid rgba(255,159,67,0.2); }
.badge-medium-sev { background: var(--medium-bg); color: var(--medium); border: 1px solid rgba(255,211,42,0.2); }
.badge-low-sev { background: var(--low-bg); color: var(--low); border: 1px solid rgba(46,213,115,0.2); }
.badge-info-sev { background: var(--info-bg); color: var(--info); border: 1px solid rgba(112,161,255,0.2); }
.category-tag {
  padding: 3px 8px; border-radius: 4px; font-size: 11px;
  background: rgba(167,139,250,0.1); color: var(--accent-purple);
  border: 1px solid rgba(167,139,250,0.2);
}
.chevron { color: var(--text-muted); transition: transform 0.2s; font-size: 12px; }
.issue-card.expanded .chevron { transform: rotate(90deg); }

.issue-body { display: none; padding: 0 20px 20px; border-top: 1px solid var(--border); }
.issue-card.expanded .issue-body { display: block; }
.issue-description { font-size: 14px; color: var(--text-secondary); line-height: 1.7; margin: 16px 0; }
.issue-location {
  display: inline-flex; align-items: center; gap: 6px;
  font-family: 'JetBrains Mono', monospace; font-size: 12px;
  background: var(--bg-secondary); padding: 4px 10px; border-radius: 6px;
  color: var(--text-secondary); border: 1px solid var(--border); margin-bottom: 14px;
}
.code-block {
  background: var(--bg-secondary); border: 1px solid var(--border);
  border-radius: 8px; overflow: hidden; margin-bottom: 16px;
}
.code-block-header {
  display: flex; align-items: center; justify-content: space-between;
  padding: 8px 14px; border-bottom: 1px solid var(--border);
  font-size: 12px; color: var(--text-muted);
}
.copy-btn {
  cursor: pointer; padding: 2px 8px; border-radius: 4px;
  border: 1px solid var(--border); background: transparent;
  color: var(--text-muted); font-size: 11px; transition: all 0.15s;
}
.copy-btn:hover { border-color: var(--accent-blue); color: var(--accent-blue); }
.code-content {
  padding: 14px; font-family: 'JetBrains Mono', monospace; font-size: 12px;
  line-height: 1.6; overflow-x: auto; color: var(--text-primary);
  white-space: pre;
}
.diff-before { background: rgba(255,71,87,0.05); }
.diff-after { background: rgba(46,213,115,0.05); }
.diff-line-del { background: rgba(255,71,87,0.15); display: block; }
.diff-line-add { background: rgba(46,213,115,0.15); display: block; }

.compliance-tags { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 12px; }
.compliance-tag {
  font-size: 11px; padding: 3px 8px; border-radius: 4px;
  font-family: 'JetBrains Mono', monospace; font-weight: 600;
}
.owasp-tag { background: rgba(79,156,249,0.1); color: var(--accent-blue); border: 1px solid rgba(79,156,249,0.2); }
.cwe-tag { background: rgba(167,139,250,0.1); color: var(--accent-purple); border: 1px solid rgba(167,139,250,0.2); }
.fix-time { display: flex; align-items: center; gap: 6px; font-size: 12px; color: var(--text-muted); margin-top: 10px; }

/* ── Priority Queue ───────────────────────────────────────────────────── */
.priority-table {
  width: 100%; border-collapse: collapse;
  background: var(--bg-card); border-radius: 16px; overflow: hidden;
  border: 1px solid var(--border); box-shadow: var(--shadow);
}
.priority-table thead tr { background: var(--bg-secondary); }
.priority-table th {
  padding: 14px 16px; font-size: 11px; font-weight: 700;
  letter-spacing: 0.8px; text-transform: uppercase; color: var(--text-muted);
  text-align: left; border-bottom: 1px solid var(--border);
}
.priority-table td { padding: 14px 16px; font-size: 13px; border-bottom: 1px solid var(--border); }
.priority-table tr:last-child td { border-bottom: none; }
.priority-table tr:hover td { background: var(--bg-card-hover); }
.priority-score {
  font-family: 'JetBrains Mono', monospace; font-weight: 700;
  color: var(--accent-blue);
}
.file-path {
  font-family: 'JetBrains Mono', monospace; font-size: 12px;
  color: var(--text-secondary); max-width: 280px;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}

/* ── Security ─────────────────────────────────────────────────────────── */
.threat-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-top: 28px; }
.threat-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 16px; padding: 24px; box-shadow: var(--shadow);
}
.threat-card h3 { font-size: 14px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.5px; color: var(--text-muted); margin-bottom: 14px; display: flex; align-items: center; gap: 8px; }
.threat-items { display: flex; flex-direction: column; gap: 8px; }
.threat-item {
  padding: 10px 14px; background: var(--bg-secondary);
  border: 1px solid var(--border); border-radius: 8px;
  font-size: 13px; color: var(--text-secondary); line-height: 1.5;
}
.risk-level-badge {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 8px 16px; border-radius: 8px; font-weight: 700; font-size: 14px;
  margin-bottom: 20px;
}
.risk-critical { background: var(--critical-bg); color: var(--critical); border: 1px solid rgba(255,71,87,0.3); }
.risk-high { background: var(--high-bg); color: var(--high); border: 1px solid rgba(255,159,67,0.3); }
.risk-medium { background: var(--medium-bg); color: var(--medium); border: 1px solid rgba(255,211,42,0.3); }
.risk-low { background: var(--low-bg); color: var(--low); border: 1px solid rgba(46,213,115,0.3); }

/* ── Missing Files ────────────────────────────────────────────────────── */
.missing-list { display: flex; flex-direction: column; gap: 10px; }
.missing-item {
  display: flex; align-items: flex-start; gap: 14px;
  background: var(--bg-card); border: 1px solid var(--border);
  border-left: 3px solid var(--high); border-radius: 12px;
  padding: 16px 20px;
}
.missing-icon { font-size: 18px; margin-top: 1px; }
.missing-text { font-size: 14px; line-height: 1.6; }
.missing-filename { font-weight: 700; font-family: 'JetBrains Mono', monospace; font-size: 13px; }
.missing-desc { color: var(--text-secondary); font-size: 13px; }

/* ── Files tree ───────────────────────────────────────────────────────── */
.files-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 12px; }
.file-card {
  background: var(--bg-card); border: 1px solid var(--border);
  border-radius: 12px; padding: 16px 18px; cursor: pointer;
  transition: all 0.15s;
}
.file-card:hover { border-color: var(--border-glow); box-shadow: var(--shadow); }
.file-card-name {
  font-family: 'JetBrains Mono', monospace; font-size: 12px; font-weight: 600;
  color: var(--text-primary); margin-bottom: 8px;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.file-card-meta { display: flex; gap: 8px; flex-wrap: wrap; }
.file-stat { font-size: 11px; color: var(--text-muted); display: flex; align-items: center; gap: 4px; }
.file-issue-dots { display: flex; gap: 4px; margin-top: 8px; }
.dot { width: 8px; height: 8px; border-radius: 50%; }

/* ── Bar chart ────────────────────────────────────────────────────────── */
.bar-chart { margin: 20px 0; }
.bar-row { display: flex; align-items: center; gap: 12px; margin-bottom: 10px; }
.bar-label { min-width: 80px; font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; }
.bar-track { flex: 1; height: 10px; background: var(--bg-secondary); border-radius: 6px; overflow: hidden; }
.bar-fill { height: 100%; border-radius: 6px; transition: width 1s cubic-bezier(0.4,0,0.2,1); }
.bar-count { min-width: 40px; text-align: right; font-size: 13px; font-weight: 700; font-family: 'JetBrains Mono', monospace; }

/* ── PDF button ───────────────────────────────────────────────────────── */
.pdf-btn {
  position: fixed; bottom: 28px; right: 28px;
  background: linear-gradient(135deg, var(--accent-blue), var(--accent-purple));
  color: white; border: none; border-radius: 50px;
  padding: 14px 24px; font-size: 14px; font-weight: 700;
  cursor: pointer; box-shadow: 0 8px 32px rgba(79,156,249,0.4);
  display: flex; align-items: center; gap: 8px;
  transition: all 0.2s; z-index: 1000; font-family: 'Space Grotesk', sans-serif;
}
.pdf-btn:hover { transform: translateY(-2px); box-shadow: 0 12px 40px rgba(79,156,249,0.5); }

/* ── Scrollbar ────────────────────────────────────────────────────────── */
::-webkit-scrollbar { width: 6px; height: 6px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: var(--border-glow); border-radius: 3px; }
::-webkit-scrollbar-thumb:hover { background: var(--text-muted); }

/* ── Responsive ───────────────────────────────────────────────────────── */
@media (max-width: 900px) {
  .layout { grid-template-columns: 1fr; }
  .sidebar { position: relative; height: auto; }
  .section { padding: 24px; }
  .overview-grid { grid-template-columns: 1fr; }
  .threat-grid { grid-template-columns: 1fr; }
}

@media print {
  .sidebar { display: none; }
  .layout { grid-template-columns: 1fr; }
  .section { display: block !important; page-break-before: always; }
  .section:first-of-type { page-break-before: avoid; }
  .pdf-btn { display: none; }
}

/* ── Animations ───────────────────────────────────────────────────────── */
@keyframes fadeIn { from { opacity: 0; transform: translateY(8px); } to { opacity: 1; transform: translateY(0); } }
.section.active { animation: fadeIn 0.25s ease; }
@keyframes pulse { 0%,100% { opacity:1; } 50% { opacity:0.5; } }
.live-badge { display: inline-block; width: 8px; height: 8px; background: var(--low); border-radius: 50%; animation: pulse 2s infinite; }
</style>
</head>
<body>
<div class="layout">
  <!-- Sidebar -->
  <aside class="sidebar">
    <div class="sidebar-logo">
      <div class="logo-eye">🔭</div>
      <div>
        <div class="logo-text">Argus</div>
        <div class="logo-version">Code Intelligence Platform v1.0</div>
      </div>
    </div>
    <nav class="sidebar-nav">
      <div class="nav-section">
        <div class="nav-label">Report</div>
        <a class="nav-item active" onclick="showSection('overview')">📊 Overview</a>
        <a class="nav-item" onclick="showSection('summary')">🤖 AI Summary</a>
      </div>
      <div class="nav-section">
        <div class="nav-label">Issues</div>
        <a class="nav-item" onclick="showSection('issues')">
          🐛 All Issues
          {% if severity_counts.critical > 0 %}
          <span class="nav-badge badge-critical">{{ severity_counts.critical }} critical</span>
          {% elif severity_counts.high > 0 %}
          <span class="nav-badge badge-high">{{ severity_counts.high }} high</span>
          {% endif %}
        </a>
        <a class="nav-item" onclick="showSection('priority')">🎯 Priority Queue</a>
        <a class="nav-item" onclick="showSection('security')">🛡 Security</a>
      </div>
      <div class="nav-section">
        <div class="nav-label">Analysis</div>
        <a class="nav-item" onclick="showSection('files')">📁 Files</a>
        <a class="nav-item" onclick="showSection('missing')">⚠️ Missing Files</a>
      </div>
    </nav>
    <div class="sidebar-footer">
      <div class="theme-toggle" onclick="toggleTheme()">
        <span>🌙 Dark mode</span>
        <div class="toggle-switch on" id="themeSwitch"><div class="toggle-dot"></div></div>
      </div>
    </div>
  </aside>

  <!-- Main -->
  <main class="main">

    <!-- ── Overview ── -->
    <section class="section active" id="section-overview">
      <div class="hero-header">
        <div>
          <div class="hero-title">{{ report_title }}</div>
          <div class="hero-subtitle">
            Scanned {{ result.repo_profile.scanned_files }} files &nbsp;·&nbsp;
            {{ result.all_issues | length }} issues found &nbsp;·&nbsp;
            {{ "%.1f"|format(result.total_scan_duration_ms / 1000) }}s
          </div>
        </div>
        <div class="hero-meta">
          <span class="meta-tag">{{ result.scan_id }}</span>
          <span class="meta-tag">{{ scan_date }}</span>
          {% if result.repo_profile.git_branch %}
          <span class="meta-tag">⎇ {{ result.repo_profile.git_branch }}{% if result.repo_profile.git_commit %} @ {{ result.repo_profile.git_commit }}{% endif %}</span>
          {% endif %}
        </div>
      </div>

      <!-- Health ring + KPIs -->
      <div style="display:flex; gap:24px; align-items:flex-start; flex-wrap:wrap; margin-bottom:32px;">
        <div class="health-ring-container">
          <div class="health-ring">
            <svg viewBox="0 0 120 120" width="120" height="120">
              <circle class="health-ring-bg" cx="60" cy="60" r="52"/>
              <circle class="health-ring-fill" id="healthRing" cx="60" cy="60" r="52"
                stroke="{{ health_color }}"
                stroke-dasharray="{{ health_circumference }}"
                stroke-dashoffset="{{ health_offset }}"/>
            </svg>
            <div class="health-ring-text">
              <span class="health-score-num" style="color:{{ health_color }}">{{ result.health_score }}</span>
              <span class="health-score-label">HEALTH</span>
            </div>
          </div>
          <span class="health-ring-label" style="color:{{ health_color }}">{{ health_label }}</span>
        </div>
        <div class="kpi-grid" style="flex:1; min-width:0;">
          <div class="kpi-card kpi-critical">
            <div class="kpi-label">Critical</div>
            <div class="kpi-value">{{ severity_counts.critical }}</div>
            <div class="kpi-sub">Immediate action required</div>
          </div>
          <div class="kpi-card kpi-high">
            <div class="kpi-label">High</div>
            <div class="kpi-value">{{ severity_counts.high }}</div>
            <div class="kpi-sub">Address within sprint</div>
          </div>
          <div class="kpi-card kpi-medium">
            <div class="kpi-label">Medium</div>
            <div class="kpi-value">{{ severity_counts.medium }}</div>
            <div class="kpi-sub">Plan for next cycle</div>
          </div>
          <div class="kpi-card kpi-low">
            <div class="kpi-label">Low / Info</div>
            <div class="kpi-value">{{ severity_counts.low + severity_counts.info }}</div>
            <div class="kpi-sub">Technical debt</div>
          </div>
          <div class="kpi-card kpi-neutral">
            <div class="kpi-label">Files Scanned</div>
            <div class="kpi-value">{{ result.repo_profile.scanned_files }}</div>
            <div class="kpi-sub">{{ result.repo_profile.primary_language.value }}</div>
          </div>
          <div class="kpi-card kpi-neutral">
            <div class="kpi-label">Est. Fix Time</div>
            <div class="kpi-value">{{ total_fix_hours }}h</div>
            <div class="kpi-sub">Estimated total</div>
          </div>
        </div>
      </div>

      <!-- Severity bar chart -->
      <div class="info-card" style="margin-bottom:24px;">
        <h3>📈 Issue Distribution</h3>
        <div class="bar-chart">
          {% for sev, count, color in bar_data %}
          {% if count > 0 %}
          <div class="bar-row">
            <div class="bar-label" style="color:var(--{{ sev }})">{{ sev }}</div>
            <div class="bar-track"><div class="bar-fill" style="width:{{ (count / max_count * 100) | int }}%; background:var(--{{ sev }});"></div></div>
            <div class="bar-count" style="color:var(--{{ sev }})">{{ count }}</div>
          </div>
          {% endif %}
          {% endfor %}
        </div>
      </div>

      <!-- Overview cards -->
      <div class="overview-grid">
        <div class="info-card">
          <h3>🔍 Repository Profile</h3>
          <div class="info-row">
            <span class="info-row-label">Primary Language</span>
            <span class="info-row-value">{{ result.repo_profile.primary_language.value | title }}</span>
          </div>
          <div class="info-row">
            <span class="info-row-label">All Languages</span>
            <div class="lang-chips">{% for l in result.repo_profile.detected_languages %}<span class="lang-chip">{{ l.value }}</span>{% endfor %}</div>
          </div>
          <div class="info-row">
            <span class="info-row-label">Frameworks</span>
            <div class="lang-chips">{% for f in result.repo_profile.detected_frameworks %}<span class="lang-chip" style="background:rgba(167,139,250,0.1);border-color:rgba(167,139,250,0.2);color:var(--accent-purple)">{{ f.value }}</span>{% endfor %}{% if not result.repo_profile.detected_frameworks %}<span style="color:var(--text-muted);font-size:13px">None detected</span>{% endif %}</div>
          </div>
          <div class="info-row">
            <span class="info-row-label">Scan Duration</span>
            <span class="info-row-value">{{ "%.2f"|format(result.total_scan_duration_ms / 1000) }}s</span>
          </div>
          <div class="info-row">
            <span class="info-row-label">AI Model</span>
            <span class="info-row-value">{{ result.metadata.get('model', 'N/A') }}</span>
          </div>
        </div>
        <div class="info-card">
          <h3>✅ Infrastructure Checklist</h3>
          {% for label, flag in infra_checks %}
          <div class="info-row">
            <span class="info-row-label">{{ label }}</span>
            <span class="badge {% if flag %}badge-ok{% else %}badge-miss{% endif %}">{% if flag %}✓ Present{% else %}✗ Missing{% endif %}</span>
          </div>
          {% endfor %}
        </div>
      </div>
    </section>

    <!-- ── AI Summary ── -->
    <section class="section" id="section-summary">
      <h2 style="font-size:24px;font-weight:700;margin-bottom:8px;letter-spacing:-0.5px;">🤖 AI Executive Summary</h2>
      <p style="color:var(--text-secondary);margin-bottom:28px;">Generated by {{ result.metadata.get('model','Claude') }} — comprehensive analysis of the codebase.</p>
      <div class="summary-prose">{{ result.ai_executive_summary or "AI summary not available." }}</div>
      {% if result.ai_recommendations %}
      <h3 style="font-size:16px;font-weight:700;margin-bottom:16px;letter-spacing:-0.3px;">💡 Recommendations</h3>
      <div class="recs-list">
        {% for rec in result.ai_recommendations %}
        <div class="rec-item">
          <div class="rec-num">{{ loop.index }}</div>
          <div class="rec-text">{{ rec }}</div>
        </div>
        {% endfor %}
      </div>
      {% endif %}
    </section>

    <!-- ── All Issues ── -->
    <section class="section" id="section-issues">
      <h2 style="font-size:24px;font-weight:700;margin-bottom:8px;letter-spacing:-0.5px;">🐛 All Issues</h2>
      <p style="color:var(--text-secondary);margin-bottom:24px;">{{ result.all_issues | length }} issues found across {{ result.repo_profile.scanned_files }} files.</p>

      <div class="filters-bar">
        <button class="filter-btn active" onclick="filterIssues('all', this)">All <span class="filter-count">{{ result.all_issues | length }}</span></button>
        <button class="filter-btn" onclick="filterIssues('critical', this)" style="{% if severity_counts.critical > 0 %}border-color:var(--critical){% endif %}">🔴 Critical <span class="filter-count">{{ severity_counts.critical }}</span></button>
        <button class="filter-btn" onclick="filterIssues('high', this)">🟠 High <span class="filter-count">{{ severity_counts.high }}</span></button>
        <button class="filter-btn" onclick="filterIssues('medium', this)">🟡 Medium <span class="filter-count">{{ severity_counts.medium }}</span></button>
        <button class="filter-btn" onclick="filterIssues('low', this)">🟢 Low <span class="filter-count">{{ severity_counts.low }}</span></button>
        <button class="filter-btn" onclick="filterIssues('secrets', this)">🔑 Secrets <span class="filter-count">{{ severity_counts.secrets }}</span></button>
        <span style="width:1px;background:var(--border);margin:0 4px;align-self:stretch;"></span>
        <button class="filter-btn" onclick="filterCategory('security', this)">🛡 Security <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','security') | list | length }}</span></button>
        <button class="filter-btn" onclick="filterCategory('sast', this)">🔬 SAST <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','sast') | list | length }}</span></button>
        <button class="filter-btn" onclick="filterCategory('code_quality', this)">✨ Code Quality <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','code_quality') | list | length }}</span></button>
        <button class="filter-btn" onclick="filterCategory('configuration', this)">⚙️ Config <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','configuration') | list | length }}</span></button>
        <button class="filter-btn" onclick="filterCategory('documentation', this)">📝 Docs <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','documentation') | list | length }}</span></button>
        <button class="filter-btn" onclick="filterCategory('testing', this)">🧪 Testing <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','testing') | list | length }}</span></button>
        <button class="filter-btn" onclick="filterCategory('architecture', this)">🏗 Arch <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','architecture') | list | length }}</span></button>
        <span style="width:1px;background:var(--border);margin:0 4px;align-self:stretch;"></span>
        <button class="filter-btn" onclick="filterCategory('security', this)">🛡 Security <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','security') | list | length }}</span></button>
        <button class="filter-btn" onclick="filterCategory('sast', this)">🔬 SAST <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','sast') | list | length }}</span></button>
        <button class="filter-btn" onclick="filterCategory('code_quality', this)">✨ Code Quality <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','code_quality') | list | length }}</span></button>
        <button class="filter-btn" onclick="filterCategory('configuration', this)">⚙️ Config <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','configuration') | list | length }}</span></button>
        <button class="filter-btn" onclick="filterCategory('documentation', this)">📝 Docs <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','documentation') | list | length }}</span></button>
        <button class="filter-btn" onclick="filterCategory('testing', this)">🧪 Testing <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','testing') | list | length }}</span></button>
        <button class="filter-btn" onclick="filterCategory('architecture', this)">🏗 Arch <span class="filter-count">{{ result.all_issues | selectattr('category.value','equalto','architecture') | list | length }}</span></button>
        <div class="search-box">
          <span class="search-icon">🔍</span>
          <input class="search-input" type="text" placeholder="Search issues..." oninput="searchIssues(this.value)">
        </div>
      </div>

      <div class="issues-list" id="issuesList">
        {% for issue in result.all_issues %}
        <div class="issue-card" data-severity="{{ issue.severity.value }}" data-category="{{ issue.category.value }}" data-title="{{ issue.title | lower }}" data-desc="{{ issue.description | lower }}" onclick="toggleIssue(this)">
          <div class="issue-header">
            <div class="severity-dot sev-{{ issue.severity.value }}"></div>
            <div class="issue-title">{{ issue.title }}</div>
            <div class="issue-meta">
              <span class="severity-badge badge-{{ issue.severity.value }}-sev">{{ issue.severity.value }}</span>
              <span class="category-tag">{{ issue.category.value.replace('_',' ') }}</span>
              <span class="chevron">▶</span>
            </div>
          </div>
          <div class="issue-body">
            <div class="issue-description">{{ issue.description }}</div>
            <div class="issue-location">📄 {{ issue.location.file_path }}{% if issue.location.line_start %} :{{ issue.location.line_start }}{% endif %}</div>
            {% if issue.location.snippet %}
            <div class="code-block">
              <div class="code-block-header">
                <span>Source</span>
                <button class="copy-btn" onclick="copyCode(event, this)">Copy</button>
              </div>
              <div class="code-content">{{ issue.location.snippet | e }}</div>
            </div>
            {% endif %}
            {% if issue.fix %}
            <div style="margin-top:14px;">
              <div style="font-size:13px;font-weight:700;margin-bottom:10px;color:var(--low);">💡 Suggested Fix</div>
              <div style="font-size:13px;color:var(--text-secondary);margin-bottom:10px;">{{ issue.fix.description }}</div>
              {% if issue.fix.before_code and issue.fix.after_code %}
              <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;">
                <div class="code-block diff-before">
                  <div class="code-block-header"><span style="color:var(--critical)">✗ Before</span></div>
                  <div class="code-content">{{ issue.fix.before_code | e }}</div>
                </div>
                <div class="code-block diff-after">
                  <div class="code-block-header"><span style="color:var(--low)">✓ After</span><button class="copy-btn" onclick="copyCode(event, this)">Copy</button></div>
                  <div class="code-content">{{ issue.fix.after_code | e }}</div>
                </div>
              </div>
              {% endif %}
              <div class="fix-time">⏱ Estimated fix time: <strong>{{ issue.fix.estimated_minutes }} minutes</strong></div>
            </div>
            {% endif %}
            {% if issue.compliance.owasp or issue.compliance.cwe %}
            <div class="compliance-tags">
              {% for o in issue.compliance.owasp %}<span class="compliance-tag owasp-tag">OWASP {{ o }}</span>{% endfor %}
              {% for c in issue.compliance.cwe %}<span class="compliance-tag cwe-tag">{{ c }}</span>{% endfor %}
            </div>
            {% endif %}
          </div>
        </div>
        {% else %}
        <div style="text-align:center;padding:60px;color:var(--text-muted);">
          <div style="font-size:48px;margin-bottom:16px;">✅</div>
          <div style="font-size:18px;font-weight:600;">No issues found!</div>
          <div style="font-size:14px;margin-top:8px;">Your codebase is clean.</div>
        </div>
        {% endfor %}
      </div>
    </section>

    <!-- ── Priority Queue ── -->
    <section class="section" id="section-priority">
      <h2 style="font-size:24px;font-weight:700;margin-bottom:8px;letter-spacing:-0.5px;">🎯 Priority Fix Queue</h2>
      <p style="color:var(--text-secondary);margin-bottom:28px;">Top issues ranked by composite priority score (severity × confidence).</p>
      <table class="priority-table">
        <thead>
          <tr>
            <th>#</th>
            <th>Score</th>
            <th>Severity</th>
            <th>Issue</th>
            <th>File</th>
            <th>Est. Fix</th>
            <th>OWASP/CWE</th>
          </tr>
        </thead>
        <tbody>
          {% for issue in result.top_priority_issues %}
          <tr>
            <td style="color:var(--text-muted);font-weight:700;">{{ loop.index }}</td>
            <td><span class="priority-score">{{ "%.1f"|format(issue.priority_score) }}</span></td>
            <td><span class="severity-badge badge-{{ issue.severity.value }}-sev">{{ issue.severity.value }}</span></td>
            <td style="font-weight:600;font-size:13px;max-width:300px;">{{ issue.title }}</td>
            <td><div class="file-path" title="{{ issue.location.file_path }}">{{ issue.location.file_path | truncate(40) }}{% if issue.location.line_start %}:{{ issue.location.line_start }}{% endif %}</div></td>
            <td style="color:var(--text-muted);font-size:12px;">{% if issue.fix %}{{ issue.fix.estimated_minutes }}m{% else %}—{% endif %}</td>
            <td>
              {% for o in issue.compliance.owasp[:1] %}<span class="compliance-tag owasp-tag" style="font-size:10px;">{{ o }}</span>{% endfor %}
              {% for c in issue.compliance.cwe[:1] %}<span class="compliance-tag cwe-tag" style="font-size:10px;">{{ c }}</span>{% endfor %}
            </td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </section>

    <!-- ── Security ── -->
    <section class="section" id="section-security">
      <h2 style="font-size:24px;font-weight:700;margin-bottom:8px;letter-spacing:-0.5px;">🛡 Security & Threat Model</h2>
      {% if result.threat_model %}
      <p style="color:var(--text-secondary);margin-bottom:20px;">AI-generated threat analysis based on code patterns and detected vulnerabilities.</p>
      <div class="risk-level-badge risk-{{ result.threat_model.overall_risk_level.value }}">
        Overall Risk: {{ result.threat_model.overall_risk_level.value | upper }}
      </div>
      {% if result.threat_model.narrative %}
      <div class="summary-prose">{{ result.threat_model.narrative }}</div>
      {% endif %}
      <div class="threat-grid">
        <div class="threat-card">
          <h3>🎯 Attack Surface</h3>
          <div class="threat-items">{% for item in result.threat_model.attack_surface %}<div class="threat-item">{{ item }}</div>{% endfor %}</div>
        </div>
        <div class="threat-card">
          <h3>🔀 Data Flows</h3>
          <div class="threat-items">{% for item in result.threat_model.data_flows %}<div class="threat-item">{{ item }}</div>{% endfor %}</div>
        </div>
        <div class="threat-card">
          <h3>⚠️ Top Threats (STRIDE)</h3>
          <div class="threat-items">{% for item in result.threat_model.top_threats %}<div class="threat-item">{{ item }}</div>{% endfor %}</div>
        </div>
        <div class="threat-card">
          <h3>🔒 Mitigations</h3>
          <div class="threat-items">{% for item in result.threat_model.mitigations %}<div class="threat-item">{{ item }}</div>{% endfor %}</div>
        </div>
      </div>
      {% else %}
      <div style="text-align:center;padding:60px;color:var(--text-muted);">
        <div style="font-size:48px;margin-bottom:16px;">🛡</div>
        <div>Threat model not generated. Enable ARGUS_ENABLE_THREAT_MODEL=true</div>
      </div>
      {% endif %}
    </section>

    <!-- ── Files ── -->
    <section class="section" id="section-files">
      <h2 style="font-size:24px;font-weight:700;margin-bottom:8px;letter-spacing:-0.5px;">📁 File Analysis</h2>
      <p style="color:var(--text-secondary);margin-bottom:28px;">{{ result.file_results | length }} files scanned.</p>
      <div class="files-grid">
        {% for fr in result.file_results | sort(attribute='critical_count', reverse=True) %}
        <div class="file-card">
          <div class="file-card-name" title="{{ fr.profile.path }}">{{ fr.profile.path }}</div>
          <div class="file-card-meta">
            <span class="file-stat">🔤 {{ fr.profile.language.value }}</span>
            <span class="file-stat">📏 {{ fr.profile.line_count }} lines</span>
            <span class="file-stat">🐛 {{ fr.issues | length }} issues</span>
            {% if fr.cached %}<span class="file-stat" style="color:var(--low)">⚡ cached</span>{% endif %}
          </div>
          {% if fr.issues %}
          <div class="file-issue-dots">
            {% for issue in fr.issues[:12] %}
            <div class="dot" style="background:var(--{{ issue.severity.value }})" title="{{ issue.severity.value }}: {{ issue.title }}"></div>
            {% endfor %}
            {% if fr.issues | length > 12 %}<span style="font-size:10px;color:var(--text-muted)">+{{ fr.issues | length - 12 }}</span>{% endif %}
          </div>
          {% endif %}
        </div>
        {% endfor %}
      </div>
    </section>

    <!-- ── Missing Files ── -->
    <section class="section" id="section-missing">
      <h2 style="font-size:24px;font-weight:700;margin-bottom:8px;letter-spacing:-0.5px;">⚠️ Missing Files & Recommendations</h2>
      <p style="color:var(--text-secondary);margin-bottom:28px;">Files and configurations recommended for production-ready codebases.</p>
      {% if result.missing_files %}
      <div class="missing-list">
        {% for missing in result.missing_files %}
        <div class="missing-item">
          <div class="missing-icon">📄</div>
          <div class="missing-text">
            <div class="missing-filename">{{ missing.split('—')[0].strip() }}</div>
            <div class="missing-desc">{{ missing.split('—')[1].strip() if '—' in missing else '' }}</div>
          </div>
        </div>
        {% endfor %}
      </div>
      {% else %}
      <div style="text-align:center;padding:60px;color:var(--text-muted);">
        <div style="font-size:48px;margin-bottom:16px;">✅</div>
        <div>All recommended files are present.</div>
      </div>
      {% endif %}
    </section>

  </main>
</div>

<!-- PDF Export button -->
<button class="pdf-btn" onclick="window.print()">📄 Export PDF</button>

<script>
const ISSUES_DATA = {{ issues_json }};

function showSection(name) {
  document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  document.getElementById('section-' + name).classList.add('active');
  event.currentTarget.classList.add('active');
}

function toggleIssue(card) {
  const wasExpanded = card.classList.contains('expanded');
  document.querySelectorAll('.issue-card.expanded').forEach(c => c.classList.remove('expanded'));
  if (!wasExpanded) card.classList.add('expanded');
}

let activeFilter = 'all';
let activeCategoryFilter = 'all';
let activeSearch = '';

function filterIssues(severity, btn) {
  activeFilter = severity;
  activeCategoryFilter = 'all';
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  applyFilters();
}

function filterCategory(category, btn) {
  activeCategoryFilter = category;
  activeFilter = 'all';
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  applyFilters();
}

function searchIssues(query) {
  activeSearch = query.toLowerCase();
  applyFilters();
}

function applyFilters() {
  const query = activeSearch;
  const cards = document.querySelectorAll('.issue-card');
  cards.forEach(card => {
    const sev = card.dataset.severity;
    const cat = card.dataset.category;
    const title = card.dataset.title || '';
    const desc = card.dataset.desc || '';
    const matchSeverity = activeFilter === 'all' || sev === activeFilter || (activeFilter === 'secrets' && cat === 'secrets');
    const matchCategory = activeCategoryFilter === 'all' || cat === activeCategoryFilter;
    const matchSearch = !query || title.includes(query) || desc.includes(query) || sev.includes(query) || cat.includes(query);
    card.style.display = matchSeverity && matchCategory && matchSearch ? '' : 'none';
  });
}

function copyCode(event, btn) {
  event.stopPropagation();
  const codeEl = btn.closest('.code-block').querySelector('.code-content');
  navigator.clipboard.writeText(codeEl.textContent).then(() => {
    btn.textContent = 'Copied!';
    setTimeout(() => btn.textContent = 'Copy', 2000);
  });
}

function toggleTheme() {
  const html = document.documentElement;
  const sw = document.getElementById('themeSwitch');
  const isDark = html.getAttribute('data-theme') === 'dark';
  html.setAttribute('data-theme', isDark ? 'light' : 'dark');
  sw.classList.toggle('on', !isDark);
}

// Animate health ring on load
window.addEventListener('load', () => {
  const ring = document.getElementById('healthRing');
  if (ring) {
    const target = ring.getAttribute('stroke-dashoffset');
    ring.style.strokeDashoffset = ring.getAttribute('stroke-dasharray');
    setTimeout(() => { ring.style.strokeDashoffset = target; }, 100);
  }
});
</script>
</body>
</html>
"""


class ReportRenderer:
    """Renders the Argus HTML report from a RepoAnalysisResult."""

    def __init__(self) -> None:
        self._env = Environment(loader=BaseLoader(), autoescape=False)
        self._env.filters["truncate"] = self._truncate_filter

    @staticmethod
    def _truncate_filter(s: str, length: int = 50) -> str:
        return s if len(s) <= length else "..." + s[-(length - 3):]

    def render(
        self,
        result: RepoAnalysisResult,
        report_title: str = "Argus Code Intelligence Report",
    ) -> str:
        """Render the HTML report string.

        Args:
            result: The full scan result.
            report_title: Title to show in the report header.

        Returns:
            Complete HTML string.
        """
        # Health ring geometry.
        circumference = 2 * 3.14159 * 52  # r=52
        score = result.health_score
        offset = circumference * (1 - score / 100)

        if score >= 80:
            health_color = "var(--health-good)"
            health_label = "Excellent"
        elif score >= 60:
            health_color = "var(--health-med)"
            health_label = "Fair"
        elif score >= 40:
            health_color = "var(--high)"
            health_label = "Poor"
        else:
            health_color = "var(--health-bad)"
            health_label = "Critical"

        sev = result.severity_summary
        severity_counts = {
            "critical": sev.get("critical", 0),
            "high": sev.get("high", 0),
            "medium": sev.get("medium", 0),
            "low": sev.get("low", 0),
            "info": sev.get("info", 0),
            "secrets": sum(
                1 for i in result.all_issues if i.category.value == "secrets"
            ),
        }

        bar_data = [
            ("critical", severity_counts["critical"], "critical"),
            ("high", severity_counts["high"], "high"),
            ("medium", severity_counts["medium"], "medium"),
            ("low", severity_counts["low"], "low"),
            ("info", severity_counts["info"], "info"),
        ]
        max_count = max((x[1] for x in bar_data), default=1) or 1

        # Total estimated fix hours.
        total_fix_min = sum(
            (i.fix.estimated_minutes for i in result.all_issues if i.fix), 0
        )
        total_fix_hours = round(total_fix_min / 60, 1)

        infra_checks = [
            (".gitignore", result.repo_profile.has_gitignore),
            (".env.example", result.repo_profile.has_env_example),
            ("README", result.repo_profile.has_readme),
            ("LICENSE", result.repo_profile.has_license),
            ("CI/CD Config", result.repo_profile.has_ci_config),
            ("Tests", result.repo_profile.has_tests),
            ("Lock File", result.repo_profile.has_lock_file),
            ("Dockerfile", result.repo_profile.has_dockerfile),
        ]

        template = self._env.from_string(_HTML_TEMPLATE)
        return template.render(
            result=result,
            report_title=report_title,
            scan_date=datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
            health_color=health_color,
            health_label=health_label,
            health_circumference=f"{circumference:.1f}",
            health_offset=f"{offset:.1f}",
            severity_counts=severity_counts,
            bar_data=bar_data,
            max_count=max_count,
            total_fix_hours=total_fix_hours,
            infra_checks=infra_checks,
            issues_json=json.dumps([], ensure_ascii=False),
        )

    def write(
        self,
        result: RepoAnalysisResult,
        output_dir: Path,
        report_title: str = "Argus Code Intelligence Report",
    ) -> Path:
        """Write the HTML report to disk.

        Args:
            result: The full scan result.
            output_dir: Directory to write report to.
            report_title: Report title.

        Returns:
            Path to written HTML file.
        """
        output_dir.mkdir(parents=True, exist_ok=True)
        html = self.render(result, report_title)
        out_path = output_dir / f"argus-report-{result.scan_id}.html"
        out_path.write_text(html, encoding="utf-8")
        _log.info("report.written", path=str(out_path))
        return out_path
