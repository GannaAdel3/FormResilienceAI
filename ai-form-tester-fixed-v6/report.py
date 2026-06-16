"""
report.py — Console Report

Renders a detailed, human-readable security test report to stdout.

Sections:
  1. Header
  2. Run Summary        — form type, persona, URL, HTTP status, submit count
  3. Fields Tested      — each field: name, type, classification, selector,
                          payload sent (full value shown, long ones truncated)
  4. Monitor Events     — same-origin HTTP errors, console errors, JS crashes,
                          JS alerts, third-party errors (informational)
  5. Findings           — each finding: severity, what happened, why it matters,
                          what to fix, full evidence list
  6. Verdict Banner
"""

from __future__ import annotations
import sys


# ---------------------------------------------------------------------------
# ANSI colour helpers — disabled automatically when stdout is not a TTY
# ---------------------------------------------------------------------------

_USE_COLOR: bool = sys.stdout.isatty()


class _C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    WHITE  = "\033[97m"
    CYAN   = "\033[96m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    RED    = "\033[91m"
    BRED   = "\033[31;1m"
    BLUE   = "\033[94m"
    GRAY   = "\033[90m"
    PURPLE = "\033[95m"
    ORANGE = "\033[33m"


def _c(code: str, text: str) -> str:
    if not _USE_COLOR:
        return text
    return f"{code}{text}{_C.RESET}"


# ---------------------------------------------------------------------------
# Style maps
# ---------------------------------------------------------------------------

_SEVERITY_COLOR: dict[str, str] = {
    "info":     _C.CYAN,
    "low":      _C.GREEN,
    "medium":   _C.YELLOW,
    "high":     _C.RED,
    "critical": _C.BRED,
}
_SEVERITY_ICON: dict[str, str] = {
    "info":     "ℹ",
    "low":      "○",
    "medium":   "◆",
    "high":     "▲",
    "critical": "✖",
}
_CATEGORY_LABEL: dict[str, str] = {
    "possible_xss":              "Possible XSS (Cross-Site Scripting)",
    "possible_sql_injection":    "Possible SQL Injection",
    "duplicate_submission_risk": "Duplicate Submission Risk",
    "validation_weakness":       "Validation Weakness",
    "no_issue_detected":         "No Issue Detected",
}
_CATEGORY_EXPLANATION: dict[str, str] = {
    "possible_xss": (
        "XSS allows attackers to inject malicious JavaScript into your page. "
        "When other users visit the page, their browsers execute the script, "
        "which can steal session cookies, redirect users, or deface the UI."
    ),
    "possible_sql_injection": (
        "SQL Injection allows attackers to manipulate your database queries by "
        "embedding SQL syntax in form fields. This can expose, modify, or delete "
        "data, and in severe cases gives full control of the database server."
    ),
    "duplicate_submission_risk": (
        "The server accepted multiple identical form submissions within milliseconds. "
        "This can create duplicate database records, process payments twice, "
        "or allow race conditions in business logic."
    ),
    "validation_weakness": (
        "The server accepted oversized or malformed input without returning a "
        "validation error. Missing length/encoding checks can cause buffer overflows, "
        "database truncation errors, or unexpected application behaviour."
    ),
    "no_issue_detected": (
        "No security anomalies were detected during this test run. "
        "The form responded as expected to the test inputs."
    ),
}
_CATEGORY_REMEDIATION: dict[str, str] = {
    "possible_xss": (
        "• Escape all user input before rendering it in HTML (use a templating engine).\n"
        "• Apply a strict Content-Security-Policy (CSP) header.\n"
        "• Use HTTPOnly and Secure flags on session cookies.\n"
        "• Validate and sanitise input server-side — never trust client-side only."
    ),
    "possible_sql_injection": (
        "• Use parameterised queries / prepared statements — never string-concatenate SQL.\n"
        "• Apply an ORM (SQLAlchemy, Django ORM) that handles escaping automatically.\n"
        "• Run the database user with least-privilege permissions.\n"
        "• Never expose raw database error messages to the client."
    ),
    "duplicate_submission_risk": (
        "• Implement a CSRF / idempotency token that expires after one use.\n"
        "• Disable the submit button after first click via JavaScript.\n"
        "• Use a server-side deduplication key (user + timestamp + action hash).\n"
        "• Return HTTP 303 See Other after successful POST (PRG pattern)."
    ),
    "validation_weakness": (
        "• Enforce maxlength on all text inputs server-side (not just HTML attribute).\n"
        "• Validate encoding — reject inputs containing null bytes or control chars.\n"
        "• Return HTTP 400 Bad Request with a clear error message on invalid input.\n"
        "• Apply schema validation (Pydantic, Marshmallow, Cerberus) at the API layer."
    ),
    "no_issue_detected": "",
}
_CLASS_COLOR: dict[str, str] = {
    "email":    _C.CYAN,
    "password": _C.RED,
    "text":     _C.WHITE,
    "textarea": _C.BLUE,
    "number":   _C.PURPLE,
    "checkbox": _C.YELLOW,
    "radio":    _C.YELLOW,
    "select":   _C.GREEN,
}

_REPORT_WIDTH: int = 68


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def print_report(analysis: dict) -> None:
    """
    Print a full detailed security test report to stdout.

    Args:
        analysis: Enriched dict from result_analyzer + main.py containing:
                  persona, findings, verdict, has_issues, form_type,
                  form_index, url, fields, payloads, monitor, exec_result.
    """
    lines = _build_report(analysis)
    print("\n".join(lines))


# ---------------------------------------------------------------------------
# Report assembly
# ---------------------------------------------------------------------------

def _build_report(analysis: dict) -> list[str]:
    lines: list[str] = []
    _add_header(lines)
    _add_run_summary(lines, analysis)
    _add_fields_table(lines, analysis)
    _add_findings(lines, analysis)
    _add_verdict(lines, analysis)
    lines.append(_separator())
    return lines


# ---------------------------------------------------------------------------
# Section 1 — Header
# ---------------------------------------------------------------------------

def _add_header(lines: list[str]) -> None:
    lines.append("")
    lines.append(_separator())
    lines.append(_c(_C.BOLD + _C.WHITE, "  AI FORM SECURITY TEST REPORT"))
    lines.append(_separator())


# ---------------------------------------------------------------------------
# Section 2 — Run Summary
# ---------------------------------------------------------------------------

def _add_run_summary(lines: list[str], analysis: dict) -> None:
    """
    Print top-level metadata about the test run:
    form type, persona used, URL tested, HTTP response status,
    final landing URL after submission, and submit click count.
    """
    form_type   = analysis.get("form_type",   "unknown")
    form_index  = analysis.get("form_index",  0)
    persona     = analysis.get("persona",     "unknown")
    url         = analysis.get("url",         "—")
    has_issues  = analysis.get("has_issues",  False)
    exec_result = analysis.get("exec_result", {})

    status_code   = exec_result.get("status_code")
    final_url     = exec_result.get("final_url", "—")
    page_title    = exec_result.get("page_title", "—")
    fields_filled = exec_result.get("fields_filled", 0)
    submit_clicks = exec_result.get("submit_clicks", 0)
    exception     = exec_result.get("exception", "")

    status_text = _c(_C.RED, "ISSUES FOUND") if has_issues else _c(_C.GREEN, "CLEAN")
    http_color  = _C.GREEN if status_code and status_code < 400 else _C.RED
    http_text   = _c(http_color, str(status_code) if status_code else "none captured")

    lines.append("")
    lines.append(_c(_C.BOLD, "  RUN SUMMARY"))
    lines.append(_thin_separator())
    lines.append("")
    round_info  = analysis.get("round", "")
    round_label = analysis.get("round_label", "")

    if round_info:
        lines.append(f"  {'Payload Round:':<20}{_c(_C.ORANGE, round_info)}  {_c(_C.DIM, round_label)}")
    lines.append(f"  {'Target URL:':<20}{_c(_C.CYAN, url)}")
    lines.append(f"  {'Form Type:':<20}{_c(_C.CYAN, form_type)}  (form index {form_index})")
    lines.append(f"  {'Persona Used:':<20}{_c(_C.CYAN, persona)}")
    lines.append(f"  {'Fields Filled:':<20}{_c(_C.WHITE, str(fields_filled))}")
    lines.append(f"  {'Submit Clicks:':<20}{_c(_C.WHITE, str(submit_clicks))}")
    lines.append(f"  {'HTTP Status:':<20}{http_text}")
    lines.append(f"  {'Final URL:':<20}{_c(_C.GRAY, final_url)}")
    lines.append(f"  {'Page Title:':<20}{_c(_C.GRAY, page_title)}")
    lines.append(f"  {'Result:':<20}{status_text}")

    if exception:
        lines.append(f"  {'Exception:':<20}{_c(_C.RED, exception)}")

    lines.append("")


# ---------------------------------------------------------------------------
# Section 3 — Fields Tested
# ---------------------------------------------------------------------------

def _add_fields_table(lines: list[str], analysis: dict) -> None:
    """
    For every field in the form show:
      - Field name and HTML selector
      - HTML type and semantic classification
      - The exact payload that was sent (full value, long ones truncated at 80 chars)
      - Whether the field was successfully filled
    """
    fields   = analysis.get("fields",   [])
    payloads = analysis.get("payloads", {})

    if not fields:
        return

    lines.append(_c(_C.BOLD, "  FIELDS TESTED"))
    lines.append(_thin_separator())
    lines.append("")

    for i, field in enumerate(fields, start=1):
        name           = field.get("name",           "—")
        html_type      = field.get("type",           "—")
        classification = field.get("classification", "—")
        selector       = field.get("selector",       "")
        raw_payload    = payloads.get(selector, "")

        cls_color = _CLASS_COLOR.get(classification, _C.WHITE)

        lines.append(
            f"  {_c(_C.BOLD, f'Field {i}:')}  "
            f"{_c(_C.WHITE + _C.BOLD, name)}"
        )
        lines.append(f"    {'Selector:':<16}{_c(_C.GRAY,   selector  or '—')}")
        lines.append(f"    {'HTML Type:':<16}{_c(_C.GRAY,   html_type)}")
        lines.append(f"    {'Classification:':<16}{_c(cls_color, classification)}")

        if raw_payload:
            # Show full payload — truncate only at 80 chars
            display, note = _format_payload_full(raw_payload)
            lines.append(f"    {'Payload Sent:':<16}{_c(_C.YELLOW, display)}")
            if note:
                lines.append(f"    {'':<16}{_c(_C.DIM, note)}")
        else:
            lines.append(f"    {'Payload Sent:':<16}{_c(_C.DIM, '(none — field skipped or not fillable)')}")

        lines.append("")

    lines.append("")


def _format_payload_full(value: str) -> tuple[str, str]:
    """
    Return (display_string, extra_note).

    Renders up to 80 chars of the value. If longer, shows char count.
    Replaces control chars with readable escape sequences.
    """
    text = (
        str(value)
        .replace("\x00", "\\x00")
        .replace("\n",   "\\n")
        .replace("\r",   "\\r")
        .replace("\t",   "\\t")
    )
    total = len(value)
    if len(text) <= 80:
        return text, ""
    return text[:80] + "…", f"(truncated — {total} characters total)"


# ---------------------------------------------------------------------------
# Section 4 — Monitor Events
# ---------------------------------------------------------------------------

def _add_monitor_events(lines: list[str], analysis: dict) -> None:
    """
    Print everything the monitor captured during the test:
      - Same-origin HTTP errors (4xx / 5xx) — these are real problems
      - Browser console errors and warnings
      - Uncaught JavaScript exceptions (page crashes)
      - JavaScript alert() / confirm() dialogs
      - Third-party HTTP errors (informational — not counted as issues)
    """
    monitor = analysis.get("monitor", {})
    if not monitor:
        return

    summary         = monitor.get("summary",         {})
    http_errors     = monitor.get("http_errors",     [])
    server_errors   = monitor.get("server_errors",   [])
    console_errors  = monitor.get("console_errors",  [])
    page_crashes    = monitor.get("page_crashes",    [])
    alerts          = monitor.get("alerts",          [])
    third_party          = monitor.get("third_party_errors",  [])
    third_party_console  = monitor.get("third_party_console", [])
    origin               = monitor.get("origin", "—")

    total = summary.get("total_issues", 0)
    severity_badge_color = _SEVERITY_COLOR.get(summary.get("severity", "info"), _C.CYAN)

    lines.append(_c(_C.BOLD, "  MONITOR EVENTS"))
    lines.append(_thin_separator())
    lines.append("")

    worst_sev = summary.get("severity", "info")
    lines.append(f"  {'Page Origin:':<26}{_c(_C.GRAY, origin)}")
    lines.append(
        f"  {'Same-Origin Issues:':<26}"
        f"{_c(severity_badge_color, str(total))}  "
        f"{_c(_C.DIM, '(worst severity: ' + worst_sev + ')')}"
    )
    tp_http    = len(third_party)
    tp_console = len(third_party_console)
    tp_total   = tp_http + tp_console
    lines.append(
        f"  {'Third-Party Noise (ignored):':<30}"
        f"{_c(_C.GRAY, str(tp_total))}  "
        f"{_c(_C.DIM, f'({tp_http} HTTP errors, {tp_console} console messages)')}"
    )
    lines.append("")

    # ── Same-origin HTTP errors ───────────────────────────────────────────
    if http_errors:
        lines.append(_c(_C.RED + _C.BOLD, f"  HTTP Errors ({len(http_errors)})"))
        for err in http_errors:
            status   = err.get("status",   "?")
            method   = err.get("method",   "?")
            err_url  = err.get("url",      "?")
            sev      = err.get("severity", "error")
            color    = _C.BRED if sev == "critical" else _C.RED
            lines.append(
                f"    {_c(color, f'HTTP {status}')}  "
                f"{_c(_C.GRAY, method)}  "
                f"{_c(_C.GRAY, _truncate(err_url, 60))}"
            )
            if status >= 500:
                lines.append(
                    _c(_C.DIM,
                       "      → Server error: the server crashed or threw an unhandled exception.")
                )
            elif status >= 400:
                lines.append(
                    _c(_C.DIM,
                       "      → Client error: the request was rejected by the server.")
                )
        lines.append("")

    # ── Console errors ────────────────────────────────────────────────────
    if console_errors:
        lines.append(_c(_C.YELLOW + _C.BOLD, f"  Console Messages ({len(console_errors)})"))
        for msg in console_errors:
            level    = msg.get("level",    "error")
            text     = msg.get("text",     "")
            location = msg.get("location", "")
            color    = _C.RED if level == "error" else _C.YELLOW
            lines.append(f"    {_c(color, f'[{level.upper()}]')}  {_c(_C.GRAY, _truncate(text, 70))}")
            if location:
                lines.append(f"    {'':<10}{_c(_C.DIM, f'at {_truncate(location, 60)}')}")
        lines.append("")

    # ── JS page crashes ───────────────────────────────────────────────────
    if page_crashes:
        lines.append(_c(_C.BRED + _C.BOLD, f"  JavaScript Exceptions ({len(page_crashes)})"))
        for crash in page_crashes:
            lines.append(f"    {_c(_C.RED, '✖')}  {_c(_C.GRAY, _truncate(crash.get('message', ''), 80))}")
        lines.append("")

    # ── JS alerts ─────────────────────────────────────────────────────────
    if alerts:
        lines.append(_c(_C.RED + _C.BOLD, f"  JavaScript Dialogs ({len(alerts)})"))
        lines.append(
            _c(_C.DIM,
               "  ↳ A dialog firing in response to a payload is a strong XSS indicator.")
        )
        for alert in alerts:
            dialog_type = alert.get("type",    "alert")
            message     = alert.get("message", "")
            lines.append(
                f"    {_c(_C.RED, f'[{dialog_type.upper()}]')}  "
                f"message: {_c(_C.YELLOW, repr(message))}"
            )
        lines.append("")

    # ── Third-party errors (informational) ────────────────────────────────
    if third_party:
        lines.append(_c(_C.DIM, f"  Third-Party Errors ({len(third_party)}) — informational only"))
        lines.append(
            _c(_C.DIM,
               "  ↳ These come from external domains (analytics, fonts, CDN).")
        )
        lines.append(
            _c(_C.DIM,
               "    They are NOT caused by your form and do NOT affect the verdict.")
        )
        for err in third_party[:5]:   # cap at 5 so report doesn't get noisy
            lines.append(
                _c(_C.GRAY,
                   f"    HTTP {err.get('status','?')}  {err.get('method','?')}  "
                   f"{_truncate(err.get('url','?'), 55)}")
            )
        if len(third_party) > 5:
            lines.append(_c(_C.DIM, f"    … and {len(third_party) - 5} more (suppressed)"))
        lines.append("")

    # ── All clear ─────────────────────────────────────────────────────────
    if total == 0 and not alerts and not page_crashes and not console_errors:
        lines.append(_c(_C.GREEN, "  ✔ No browser-level issues detected during execution."))
        lines.append("")

    lines.append("")


# ---------------------------------------------------------------------------
# Section 5 — Findings
# ---------------------------------------------------------------------------

def _add_findings(lines: list[str], analysis: dict) -> None:
    findings: list[dict] = analysis.get("findings", [])

    lines.append(_c(_C.BOLD, "  FINDINGS"))
    lines.append(_thin_separator())
    lines.append("")

    if not findings:
        lines.append(_c(_C.GRAY, "  No findings recorded."))
        lines.append("")
        return

    for idx, finding in enumerate(findings, start=1):
        _add_single_finding(lines, finding, idx)

    lines.append("")


def _add_single_finding(lines: list[str], finding: dict, idx: int) -> None:
    """
    Render one finding with:
      - Numbered heading + severity badge
      - What happened (description)
      - Why it matters (category explanation)
      - Full evidence list
      - How to fix it (remediation steps)
    """
    severity    = finding.get("severity",    "info").lower()
    category    = finding.get("category",    "")
    description = finding.get("description", "")
    evidence    = finding.get("evidence",    [])

    color       = _SEVERITY_COLOR.get(severity, _C.WHITE)
    icon        = _SEVERITY_ICON.get(severity,  "·")
    label       = _CATEGORY_LABEL.get(category, category.replace("_", " ").title())
    sev_badge   = _c(color, f"[{severity.upper()}]")
    explanation = _CATEGORY_EXPLANATION.get(category, "")
    remediation = _CATEGORY_REMEDIATION.get(category, "")

    # ── Heading ───────────────────────────────────────────────────────────
    lines.append(
        f"  {_c(color, icon)}  Finding {idx}:  {sev_badge}  {_c(_C.BOLD, label)}"
    )
    lines.append("")

    # ── What happened ─────────────────────────────────────────────────────
    if description:
        lines.append(_c(_C.BOLD + _C.WHITE, "     What happened:"))
        for line in _wrap(description, width=70, indent="       "):
            lines.append(line)
        lines.append("")

    # ── Why it matters ────────────────────────────────────────────────────
    if explanation:
        lines.append(_c(_C.BOLD + _C.WHITE, "     Why it matters:"))
        for line in _wrap(explanation, width=70, indent="       "):
            lines.append(line)
        lines.append("")

    # ── Evidence ──────────────────────────────────────────────────────────
    if evidence:
        lines.append(_c(_C.BOLD + _C.WHITE, "     Evidence collected:"))
        for item in evidence:
            # Multi-line evidence items (remediation with \n)
            for sub in item.split("\n"):
                lines.append(_c(_C.GRAY, f"       → {sub}"))
        lines.append("")

    # ── How to fix ────────────────────────────────────────────────────────
    if remediation and category != "no_issue_detected":
        lines.append(_c(_C.BOLD + _C.GREEN, "     How to fix:"))
        for step in remediation.split("\n"):
            if step.strip():
                lines.append(_c(_C.GREEN, f"       {step.strip()}"))
        lines.append("")

    lines.append(_c(_C.DIM, "  " + "· " * 34))
    lines.append("")


# ---------------------------------------------------------------------------
# Section 6 — Verdict
# ---------------------------------------------------------------------------

def _add_verdict(lines: list[str], analysis: dict) -> None:
    verdict    = analysis.get("verdict",    "no_issue_detected")
    has_issues = analysis.get("has_issues", False)

    lines.append(_thin_separator())

    if not has_issues:
        lines.append(
            _c(_C.GREEN + _C.BOLD,
               "  ✔  VERDICT: No security issues detected in this test run.")
        )
        lines.append(
            _c(_C.DIM,
               "     The form handled the test inputs without observable anomalies.")
        )
    else:
        label = _CATEGORY_LABEL.get(verdict, verdict.replace("_", " ").title())
        lines.append(_c(_C.RED + _C.BOLD, f"  ✖  VERDICT: {label.upper()}"))
        lines.append(
            _c(_C.YELLOW,
               "     Review the findings and remediation steps above before deploying.")
        )

    lines.append("")


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def _separator() -> str:
    return _c(_C.BOLD, "  " + "═" * _REPORT_WIDTH)

def _thin_separator() -> str:
    return _c(_C.DIM, "  " + "─" * _REPORT_WIDTH)

def _truncate(text: str, max_len: int) -> str:
    return text if len(text) <= max_len else text[:max_len] + "…"

def _wrap(text: str, width: int, indent: str) -> list[str]:
    words, lines, current = text.split(), [], ""
    for word in words:
        if current and len(current) + 1 + len(word) > width:
            lines.append(f"{indent}{current}")
            current = word
        else:
            current = f"{current} {word}".lstrip()
    if current:
        lines.append(f"{indent}{current}")
    return lines


# ---------------------------------------------------------------------------
# CLI demo
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    _sample = {
        "url":        "https://example.com/login",
        "form_type":  "login",
        "form_index": 0,
        "persona":    "attacker",
        "has_issues": True,
        "verdict":    "possible_sql_injection",
        "fields": [
            {"name": "email",    "type": "email",    "classification": "email",    "selector": "#email"},
            {"name": "password", "type": "password", "classification": "password", "selector": "#password"},
        ],
        "payloads": {
            "#email":    "<script>alert('xss')</script>",
            "#password": "' OR '1'='1",
        },
        "exec_result": {
            "status_code":   500,
            "final_url":     "https://example.com/login",
            "page_title":    "Login - Example",
            "fields_filled": 2,
            "submit_clicks": 1,
            "exception":     "",
        },
        "monitor": {
            "origin":         "https://example.com",
            "console_errors": [
                {"level": "error", "text": "Uncaught TypeError: cannot read property", "location": "app.js:42"}
            ],
            "http_errors": [
                {"url": "https://example.com/api/login", "status": 500, "method": "POST", "severity": "critical"}
            ],
            "server_errors": [
                {"url": "https://example.com/api/login", "status": 500, "method": "POST"}
            ],
            "page_crashes":       [],
            "alerts":             [{"type": "alert", "message": "xss"}],
            "third_party_errors": [
                {"url": "https://analytics.google.com/collect", "status": 404, "method": "GET", "severity": "error"}
            ],
            "summary": {
                "total_issues": 2, "has_errors": True, "severity": "critical",
                "console_count": 1, "http_error_count": 1,
                "server_error_count": 1, "crash_count": 0, "alert_count": 1,
            },
        },
        "findings": [
            {
                "category":    "possible_sql_injection",
                "severity":    "critical",
                "description": "A SQL injection payload triggered a server error (5xx). The server may be processing raw SQL input without sanitisation.",
                "evidence":    ["SQL payload sent: ' OR '1'='1", "HTTP 500 on POST https://example.com/api/login"],
            },
            {
                "category":    "possible_xss",
                "severity":    "high",
                "description": "An XSS payload was sent and a JavaScript alert dialog was triggered, confirming client-side script injection.",
                "evidence":    ["XSS payload sent: <script>alert('xss')</script>", "JS alert dialog fired with message: 'xss'"],
            },
        ],
    }
    print_report(_sample)


# ===========================================================================
# SUMMARY REPORT — printed once after all rounds complete
# ===========================================================================

def print_summary_report(analyses: list[dict], url: str) -> None:
    """
    Print a consolidated summary across all rounds and all forms.

    Shows:
      - Total rounds run, how many had issues vs clean
      - All unique findings collected, deduplicated by category
      - Per-round verdict table
      - Overall verdict (worst finding across all rounds)

    Args:
        analyses: List of per-round analysis dicts collected by main.py.
        url:      The target URL that was tested.
    """
    lines = _build_summary(analyses, url)
    print("\n".join(lines))


def _build_summary(analyses: list[dict], url: str) -> list[str]:
    lines: list[str] = []

    if not analyses:
        return lines

    # ── Aggregate stats ───────────────────────────────────────────────────
    total_rounds   = len(analyses)
    rounds_clean   = sum(1 for a in analyses if not a.get("has_issues", False))
    rounds_issues  = total_rounds - rounds_clean
    persona        = analyses[0].get("persona",   "unknown")
    form_type      = analyses[0].get("form_type", "unknown")

    # Collect all findings across rounds, deduplicated by category
    seen_categories: set[str]  = set()
    unique_findings: list[dict] = []
    for a in analyses:
        for f in a.get("findings", []):
            cat = f.get("category", "")
            if cat != "no_issue_detected" and cat not in seen_categories:
                seen_categories.add(cat)
                unique_findings.append(f)

    # Overall verdict = worst severity finding
    overall_verdict = "no_issue_detected"
    if unique_findings:
        overall_verdict = max(
            unique_findings,
            key=lambda f: _SEVERITY_RANK.get(f.get("severity", "info"), 0),
        )["category"]

    has_any_issue = bool(unique_findings)

    # ── Header ────────────────────────────────────────────────────────────
    lines.append("")
    lines.append(_summary_separator())
    lines.append(_c(_C.BOLD + _C.WHITE, "  FINAL SUMMARY REPORT  —  ALL ROUNDS"))
    lines.append(_summary_separator())
    lines.append("")

    # ── Overview ──────────────────────────────────────────────────────────
    lines.append(_c(_C.BOLD, "  OVERVIEW"))
    lines.append(_sum_thin())
    lines.append("")
    lines.append(f"  {'Target URL:':<22}{_c(_C.CYAN, url)}")
    lines.append(f"  {'Form Type:':<22}{_c(_C.CYAN, form_type)}")
    lines.append(f"  {'Persona:':<22}{_c(_C.CYAN, persona)}")
    lines.append(f"  {'Total Rounds Run:':<22}{_c(_C.WHITE, str(total_rounds))}")
    lines.append(
        f"  {'Clean Rounds:':<22}"
        f"{_c(_C.GREEN, str(rounds_clean))}  "
        f"{'Issues Rounds:':<18}{_c(_C.RED if rounds_issues else _C.GREEN, str(rounds_issues))}"
    )
    lines.append("")

    # ── Per-round verdict table ───────────────────────────────────────────
    lines.append(_c(_C.BOLD, "  ROUND-BY-ROUND RESULTS"))
    lines.append(_sum_thin())
    lines.append("")
    lines.append(
        f"  {'Round':<10}{'Verdict':<32}{'Status':<12}{'HTTP':<8}{'Issues'}"
    )
    lines.append(f"  {'─'*10}{'─'*32}{'─'*12}{'─'*8}{'─'*10}")

    for a in analyses:
        round_info  = a.get("round",       "?")
        verdict     = a.get("verdict",     "no_issue_detected")
        has_issues  = a.get("has_issues",  False)
        exec_r      = a.get("exec_result", {})
        http_status = exec_r.get("status_code")
        mon_summary = a.get("monitor",     {}).get("summary", {})
        issue_count = mon_summary.get("total_issues", 0)

        verdict_label = _CATEGORY_LABEL.get(verdict, verdict.replace("_", " ").title())
        # Truncate label to fit column
        verdict_label = verdict_label[:28] + "…" if len(verdict_label) > 28 else verdict_label

        status_text = _c(_C.RED, "ISSUES") if has_issues else _c(_C.GREEN, "CLEAN ")
        http_text   = str(http_status) if http_status else "—"
        http_color  = _C.GREEN if http_status and http_status < 400 else _C.YELLOW
        issue_text  = _c(_C.RED, str(issue_count)) if issue_count else _c(_C.GREEN, "0")

        lines.append(
            f"  {_c(_C.CYAN, str(round_info)):<22}"
            f"{_c(_C.GRAY, verdict_label):<32}"
            f"{status_text}  "
            f"{_c(http_color, http_text):<12}"
            f"{issue_text}"
        )

    lines.append("")

    # ── Unique findings ───────────────────────────────────────────────────
    lines.append(_c(_C.BOLD, "  UNIQUE FINDINGS ACROSS ALL ROUNDS"))
    lines.append(_sum_thin())
    lines.append("")

    if not unique_findings:
        lines.append(_c(_C.GREEN, "  ✔  No security issues found in any round."))
        lines.append("")
    else:
        for finding in sorted(
            unique_findings,
            key=lambda f: _SEVERITY_RANK.get(f.get("severity", "info"), 0),
            reverse=True,
        ):
            severity  = finding.get("severity",    "info")
            category  = finding.get("category",    "")
            desc      = finding.get("description", "")
            color     = _SEVERITY_COLOR.get(severity, _C.WHITE)
            icon      = _SEVERITY_ICON.get(severity, "·")
            label     = _CATEGORY_LABEL.get(category, category.replace("_", " ").title())
            remediation = _CATEGORY_REMEDIATION.get(category, "")

            lines.append(
                f"  {_c(color, icon)}  {_c(color, f'[{severity.upper()}]')}  "
                f"{_c(_C.BOLD, label)}"
            )
            if desc:
                for ln in _wrap(desc, width=70, indent="       "):
                    lines.append(ln)
            if remediation:
                lines.append(_c(_C.BOLD + _C.GREEN, "     How to fix:"))
                for step in remediation.split("\n"):
                    if step.strip():
                        lines.append(_c(_C.GREEN, f"       {step.strip()}"))
            lines.append("")

    # ── Overall verdict ───────────────────────────────────────────────────
    lines.append(_sum_thin())
    if not has_any_issue:
        lines.append(
            _c(_C.GREEN + _C.BOLD,
               "  ✔  OVERALL VERDICT: All rounds passed — no issues detected.")
        )
    else:
        label = _CATEGORY_LABEL.get(overall_verdict, overall_verdict.replace("_", " ").title())
        lines.append(_c(_C.RED + _C.BOLD, f"  ✖  OVERALL VERDICT: {label.upper()}"))
        lines.append(
            _c(_C.YELLOW,
               f"     {rounds_issues} of {total_rounds} round(s) triggered findings.")
        )
        lines.append(
            _c(_C.YELLOW,
               "     Apply the remediation steps above before deploying.")
        )

    lines.append("")
    lines.append(_summary_separator())
    lines.append("")
    return lines


# ── Summary-specific style helpers ───────────────────────────────────────────

_SUMMARY_WIDTH: int = 72

def _summary_separator() -> str:
    return _c(_C.BOLD, "  " + "█" * _SUMMARY_WIDTH)

def _sum_thin() -> str:
    return _c(_C.DIM, "  " + "─" * _SUMMARY_WIDTH)

# Expose maps needed by summary (already defined above in main report section)
_SEVERITY_RANK   = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}