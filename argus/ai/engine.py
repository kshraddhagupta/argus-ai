"""Argus — AI-powered code analysis engine.

Uses Anthropic Claude to perform deep per-file analysis,
repo-wide recommendations, auto-fix generation, and threat modeling.
Context switches based on detected language and framework.
"""

from __future__ import annotations

import asyncio
import json
import re
import uuid
from pathlib import Path

import anthropic
import structlog
import tiktoken

from argus.models import (
    CodeLocation,
    ComplianceMapping,
    FixSuggestion,
    Framework,
    Issue,
    IssueCategory,
    Language,
    RepoProfile,
    SecurityThreatModel,
    Severity,
)
from argus.otel.telemetry import traced

_log = structlog.get_logger("argus.ai")

# ---------------------------------------------------------------------------
# Prompt templates per language/framework context
# ---------------------------------------------------------------------------

_LANG_CONTEXT: dict[Language, str] = {
    Language.PYTHON: """
You are a senior Python engineer and security expert. Apply PEP 8, PEP 20, PEP 257, Google Python Style Guide,
and Python Security best practices. Consider type hints, async patterns, dependency injection,
missing __init__.py files, incorrect exception handling (bare except), mutable default arguments,
SQL injection via f-strings, insecure pickle/eval usage, and missing docstrings.
""",
    Language.JAVASCRIPT: """
You are a senior JavaScript/TypeScript engineer. Apply Airbnb/Google JS style guides.
Consider prototype pollution, eval() usage, DOM XSS vectors, async/await anti-patterns,
missing error boundaries, insecure dependencies, unvalidated user input, CORS misconfigurations,
and missing Content Security Policy headers.
""",
    Language.TYPESCRIPT: """
You are a senior TypeScript engineer. Beyond JS concerns, check: missing strict mode,
any types, unsafe type casts, missing null checks, incorrect generic constraints,
and improper interface definitions.
""",
    Language.GO: """
You are a senior Go engineer. Apply the Go Code Review Comments and Uber Go Style Guide.
Check: error handling (ignored errors), goroutine leaks, race conditions, defer in loops,
unsafe pointer usage, missing context propagation, improper channel patterns,
and unhandled panics in goroutines.
""",
    Language.RUBY: """
You are a senior Ruby/Rails engineer. Check: mass assignment vulnerabilities, SQL injection,
missing strong parameters, insecure deserialization (Marshal.load), eval() misuse,
missing CSRF protection, insecure redirects, and outdated gem dependencies.
""",
    Language.CSHARP: """
You are a senior C#/.NET engineer. Check: SQL injection, XML injection, insecure deserialization,
missing using statements, LINQ security issues, ASP.NET misconfiguration, missing input validation,
path traversal, and improper exception handling that leaks stack traces.
""",
    Language.KOTLIN: """
You are a senior Kotlin/Android/Spring engineer. Check: null safety violations, coroutine anti-patterns,
Android manifest misconfigurations, insecure data storage, improper permission usage,
missing ProGuard rules, and Spring security misconfigurations.
""",
    Language.JAVA: """
You are a senior Java engineer. Check: deserialization vulnerabilities, SQL injection,
XXE injection, SSRF, insecure random number generation, missing input validation,
Spring Security misconfigurations, log4j patterns, and excessive privileges.
""",
}

_FRAMEWORK_ADDENDUM: dict[Framework, str] = {
    Framework.DJANGO: "Focus on Django-specific issues: ORM raw() queries, missing CSRF decorators, DEBUG=True in production, ALLOWED_HOSTS, SECRET_KEY exposure, unvalidated redirects, and missing security middleware.",
    Framework.FASTAPI: "Focus on FastAPI-specific issues: missing authentication dependencies, unvalidated path parameters, missing rate limiting, Pydantic model security, CORS wildcard origins, and missing HTTPS enforcement.",
    Framework.REACT: "Focus on React-specific issues: dangerouslySetInnerHTML XSS, missing key props, prop-types or TypeScript missing, useEffect dependency arrays, state management security, and missing input sanitization.",
    Framework.NEXT_JS: "Focus on Next.js: exposed API routes, getServerSideProps security, environment variable exposure in client bundles, missing next.config.js security headers, and image optimization bypass.",
    Framework.ANGULAR: "Focus on Angular: unsafe innerHTML binding, missing DomSanitizer usage, HTTP interceptor security, CORS configuration, and Angular-specific XSS vectors.",
    Framework.SPRING: "Focus on Spring: Spring Security misconfigurations, CSRF protection, method-level security, injection attacks, actuator exposure, and insecure bean configurations.",
    Framework.RAILS: "Focus on Rails: strong parameters, AREL raw queries, file upload security, session fixation, insecure mass assignment, and missing before_action filters.",
}

# ---------------------------------------------------------------------------
# Response schema that AI must produce
# ---------------------------------------------------------------------------

_ANALYSIS_SCHEMA = """
Return ONLY a valid JSON object with this exact schema (no markdown, no prose):
{
  "issues": [
    {
      "title": "string",
      "description": "string (detailed explanation)",
      "severity": "critical|high|medium|low|info",
      "category": "security|sast|code_quality|style|documentation|testing|secrets|dependencies|configuration|architecture",
      "line_start": integer,
      "line_end": integer,
      "snippet": "string (the problematic code, max 120 chars)",
      "fix_description": "string",
      "fix_before": "string (original code)",
      "fix_after": "string (fixed code)",
      "fix_minutes": integer,
      "owasp": ["A01:2021"],
      "cwe": ["CWE-89"],
      "tags": ["string"],
      "false_positive_likelihood": float (0.0-1.0)
    }
  ],
  "summary": "string (2-3 sentences about this file)"
}
"""


class AIAnalysisEngine:
    """Async AI analysis engine powered by Anthropic Claude."""

    def __init__(
        self,
        api_key: str,
        model: str = "claude-opus-4-5",
        max_concurrent: int = 5,
        max_file_tokens: int = 8000,
        timeout: float = 120.0,
    ) -> None:
        self._client = anthropic.AsyncAnthropic(api_key=api_key)
        self._model = model
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._rate_limit_delay = 0.0
        self._max_tokens = max_file_tokens
        self._timeout = timeout
        self._enc = tiktoken.get_encoding("cl100k_base")

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @traced("ai.analyze_file")
    async def analyze_file(
        self,
        file_path: Path,
        content: str,
        language: Language,
        frameworks: list[Framework],
    ) -> tuple[list[Issue], str]:
        """Run AI analysis on a single file.

        Args:
            file_path: File path (for context only).
            content: File content.
            language: Detected language.
            frameworks: Detected frameworks.

        Returns:
            (issues, ai_summary)
        """
        truncated_content = self._truncate(content)
        lang_ctx = _LANG_CONTEXT.get(language, "You are a senior software engineer and security expert.")
        fw_addenda = " ".join(
            _FRAMEWORK_ADDENDUM[fw] for fw in frameworks if fw in _FRAMEWORK_ADDENDUM
        )

        system_prompt = f"""
{lang_ctx}
{fw_addenda}

You perform comprehensive code review covering:
1. Security vulnerabilities (OWASP Top 10, SANS Top 25)
2. Code quality and maintainability issues
3. Style and formatting violations
4. Missing documentation / docstrings / comments
5. Testing gaps (untested code paths)
6. Performance anti-patterns
7. Architecture issues
8. Hardcoded values and configuration issues

Be thorough but precise. Only report real issues with high confidence.
{_ANALYSIS_SCHEMA}
""".strip()

        user_prompt = f"""
Analyze this {language.value} file: {file_path.name}

```{language.value}
{truncated_content}
```

Return ONLY valid JSON following the schema. No markdown fences.
""".strip()

        async with self._semaphore:
            try:
                response = await asyncio.wait_for(
                    self._client.messages.create(
                        model=self._model,
                        max_tokens=2048,
                        system=system_prompt,
                        messages=[{"role": "user", "content": user_prompt}],
                    ),
                    timeout=self._timeout,
                )
                raw = response.content[0].text if response.content else "{}"
                return self._parse_file_response(raw, str(file_path))
            except asyncio.TimeoutError:
                _log.warning("ai.timeout", file=str(file_path))
                return [], "Analysis timed out."
            except anthropic.RateLimitError as exc:
                wait = 60
                _log.warning("ai.rate_limit", file=str(file_path), retry_in=wait)
                await asyncio.sleep(wait)
                try:
                    response = await asyncio.wait_for(
                        self._client.messages.create(
                            model=self._model,
                            max_tokens=2048,
                            system=system_prompt,
                            messages=[{"role": "user", "content": user_prompt}],
                        ),
                        timeout=self._timeout,
                    )
                    raw = response.content[0].text if response.content else "{}"
                    return self._parse_file_response(raw, str(file_path))
                except Exception as retry_exc:
                    _log.error("ai.rate_limit_retry_failed", file=str(file_path), error=str(retry_exc))
                    return [], "Rate limited — skipped."
            except anthropic.APIError as exc:
                _log.error("ai.api_error", file=str(file_path), error=str(exc))
                return [], f"AI analysis failed: {exc}"

    @traced("ai.repo_summary")
    async def generate_repo_summary(
        self,
        repo_profile: RepoProfile,
        all_issues: list[Issue],
        file_count: int,
    ) -> tuple[str, list[str]]:
        """Generate executive summary and recommendations for the whole repo.

        Args:
            repo_profile: Detected repo profile.
            all_issues: All discovered issues.
            file_count: Total files scanned.

        Returns:
            (executive_summary, recommendations_list)
        """
        issue_digest = self._build_issue_digest(all_issues[:100])

        prompt = f"""
You are a principal engineer conducting a final code intelligence review.

Repository Profile:
- Primary Language: {repo_profile.primary_language.value}
- Frameworks: {[f.value for f in repo_profile.detected_frameworks]}
- Files Scanned: {file_count}
- Has .gitignore: {repo_profile.has_gitignore}
- Has Tests: {repo_profile.has_tests}
- Has CI/CD: {repo_profile.has_ci_config}

Issue Summary (top 100):
{issue_digest}

Provide a JSON response with:
{{
  "executive_summary": "3-5 paragraph executive summary of overall code health, security posture, and engineering maturity",
  "recommendations": [
    "Specific, actionable recommendation 1",
    "Specific, actionable recommendation 2",
    ... (10-15 recommendations, ordered by impact)
  ]
}}

No markdown, only valid JSON.
""".strip()

        async with self._semaphore:
            try:
                response = await asyncio.wait_for(
                    self._client.messages.create(
                        model=self._model,
                        max_tokens=2048,
                        messages=[{"role": "user", "content": prompt}],
                    ),
                    timeout=self._timeout,
                )
                raw = response.content[0].text if response.content else "{}"
                data = self._safe_parse_json(raw)
                return (
                    data.get("executive_summary", ""),
                    data.get("recommendations", []),
                )
            except Exception as exc:  # noqa: BLE001
                _log.error("ai.repo_summary_failed", error=str(exc))
                return "AI summary generation failed.", []

    @traced("ai.threat_model")
    async def generate_threat_model(
        self,
        repo_profile: RepoProfile,
        critical_issues: list[Issue],
    ) -> SecurityThreatModel:
        """Generate an AI security threat model for the repository.

        Args:
            repo_profile: Detected repo profile.
            critical_issues: Critical and high severity issues.

        Returns:
            SecurityThreatModel populated by AI.
        """
        issue_text = "\n".join(
            f"- [{i.severity.value.upper()}] {i.title}: {i.description[:200]}"
            for i in critical_issues[:50]
        )

        prompt = f"""
You are a security architect. Produce a threat model for this codebase.

Tech Stack: {repo_profile.primary_language.value} / {[f.value for f in repo_profile.detected_frameworks]}
Critical/High Issues Found:
{issue_text or "None identified."}

Return ONLY valid JSON:
{{
  "attack_surface": ["list of attack surface components"],
  "data_flows": ["list of sensitive data flows"],
  "trust_boundaries": ["list of trust boundary descriptions"],
  "top_threats": ["list of top 5 threat descriptions (STRIDE format)"],
  "mitigations": ["list of mitigations for each threat"],
  "overall_risk_level": "critical|high|medium|low",
  "narrative": "2-3 paragraph threat narrative"
}}
""".strip()

        async with self._semaphore:
            try:
                response = await asyncio.wait_for(
                    self._client.messages.create(
                        model=self._model,
                        max_tokens=3000,
                        messages=[{"role": "user", "content": prompt}],
                    ),
                    timeout=self._timeout,
                )
                raw = response.content[0].text if response.content else "{}"
                data = self._safe_parse_json(raw)
                risk_raw = data.get("overall_risk_level", "medium")
                try:
                    risk = Severity(risk_raw.lower())
                except ValueError:
                    risk = Severity.MEDIUM
                return SecurityThreatModel(
                    attack_surface=data.get("attack_surface", []),
                    data_flows=data.get("data_flows", []),
                    trust_boundaries=data.get("trust_boundaries", []),
                    top_threats=data.get("top_threats", []),
                    mitigations=data.get("mitigations", []),
                    overall_risk_level=risk,
                    narrative=data.get("narrative", ""),
                )
            except Exception as exc:  # noqa: BLE001
                _log.error("ai.threat_model_failed", error=str(exc))
                return SecurityThreatModel()

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _truncate(self, content: str) -> str:
        """Truncate content to max token budget."""
        tokens = self._enc.encode(content)
        if len(tokens) <= self._max_tokens:
            return content
        truncated = self._enc.decode(tokens[: self._max_tokens])
        return truncated + "\n\n# [TRUNCATED — file exceeds token budget]"

    def _parse_file_response(self, raw: str, file_path: str) -> tuple[list[Issue], str]:
        """Parse the AI JSON response into Issue objects."""
        data = self._safe_parse_json(raw)
        issues: list[Issue] = []
        summary = data.get("summary", "")

        for item in data.get("issues", []):
            try:
                severity = Severity(item.get("severity", "medium").lower())
                category_raw = item.get("category", "code_quality").lower().replace("-", "_")
                try:
                    category = IssueCategory(category_raw)
                except ValueError:
                    category = IssueCategory.CODE_QUALITY

                fix = None
                if item.get("fix_description"):
                    fix = FixSuggestion(
                        description=item["fix_description"],
                        before_code=item.get("fix_before"),
                        after_code=item.get("fix_after"),
                        estimated_minutes=int(item.get("fix_minutes", 10)),
                    )

                issue = Issue(
                    id=f"AI-{uuid.uuid4().hex[:8].upper()}",
                    title=item.get("title", "Unnamed Issue"),
                    description=item.get("description", ""),
                    severity=severity,
                    category=category,
                    location=CodeLocation(
                        file_path=file_path,
                        line_start=int(item.get("line_start", 0)),
                        line_end=int(item.get("line_end", 0)),
                        snippet=str(item.get("snippet", ""))[:240],
                    ),
                    fix=fix,
                    compliance=ComplianceMapping(
                        owasp=item.get("owasp", []),
                        cwe=item.get("cwe", []),
                    ),
                    tags=item.get("tags", []),
                    false_positive_likelihood=float(item.get("false_positive_likelihood", 0.1)),
                )
                issues.append(issue)
            except Exception as exc:  # noqa: BLE001
                _log.debug("ai.parse_issue_failed", error=str(exc), item=str(item)[:200])

        return issues, summary

    @staticmethod
    def _safe_parse_json(raw: str) -> dict:
        """Strip markdown fences and parse JSON safely."""
        clean = re.sub(r"```(?:json)?\s*", "", raw).strip().rstrip("`").strip()
        # Find the outermost JSON object.
        start = clean.find("{")
        end = clean.rfind("}")
        if start == -1 or end == -1:
            return {}
        try:
            return json.loads(clean[start : end + 1])
        except json.JSONDecodeError:
            return {}

    @staticmethod
    def _build_issue_digest(issues: list[Issue]) -> str:
        """Build a compact text digest of issues for the summary prompt."""
        lines: list[str] = []
        for i in issues:
            lines.append(
                f"[{i.severity.value.upper()}] {i.category.value} — {i.title} "
                f"(file: {Path(i.location.file_path).name})"
            )
        return "\n".join(lines)
