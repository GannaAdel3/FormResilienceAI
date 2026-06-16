"""
result_analyzer.py — Result Analyzer

Classifies a completed test run into one or more finding categories by
applying deterministic, rule-based inspection of:

  - The monitor report  (HTTP errors, console errors, crashes, alerts)
  - The persona used    (attacker / copy_paster / impatient_user)
  - The payloads sent   (XSS strings, SQL strings, oversized input, etc.)
  - The executor result (status code, final URL, error indicators, submit count)

Five finding categories
-----------------------
  possible_xss              — XSS payload sent AND a JS alert fired
                              OR a script-shaped string reflected in the page.
  possible_sql_injection    — SQL payload sent AND a server error (5xx) occurred
                              OR a DB-error keyword appeared on the resulting page.
  duplicate_submission_risk — impatient_user sent multiple submits AND the
                              server responded with 2xx more than once, or
                              no deduplication signal was detected.
  validation_weakness       — copy_paster sent an oversized payload AND no
                              HTTP 4xx / error indicator was returned, meaning
                              the server accepted input it should have rejected.
  no_issue_detected         — none of the above rules fired.

Usage:
    from result_analyzer import analyze_result

    analysis = analyze_result({
        "monitor":  monitor_report,
        "persona":  "attacker",
        "payloads": payloads_dict,
        "result":   executor_result,
    })
    print(analysis["findings"])
"""

from __future__ import annotations


# ---------------------------------------------------------------------------
# Keyword sets used by the classification rules
# ---------------------------------------------------------------------------

# Substrings in a payload value that flag it as an XSS attempt
_XSS_PAYLOAD_MARKERS: frozenset[str] = frozenset({
    "<script", "alert(", "onerror=", "onload=", "javascript:",
    "<svg", "<img", "<iframe", "<body", "document.cookie",
})

# Substrings in a payload value that flag it as a SQL injection attempt
_SQL_PAYLOAD_MARKERS: frozenset[str] = frozenset({
    "' or ", "' union ", "drop table", "1=1", "1=0",
    "--", "/*", "*/", "xp_", "exec(", "sleep(", "benchmark(",
    "' and ", "order by", "select null",
})

# Substrings in page text / error indicators that suggest DB error leakage
_SQL_ERROR_KEYWORDS: frozenset[str] = frozenset({
    "sql", "syntax error", "mysql", "postgresql", "sqlite",
    "ora-", "odbc", "jdbc", "unclosed quotation", "unterminated string",
    "invalid query", "database error", "db error",
})

# Substrings in page text that suggest XSS reflection (beyond an alert firing)
_XSS_REFLECTION_KEYWORDS: frozenset[str] = frozenset({
    "<script>", "alert(", "onerror=", "onload=", "document.cookie",
})

# Oversized-input marker: any payload longer than this is a copy_paster payload
_LARGE_PAYLOAD_THRESHOLD: int = 200


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def analyze_result(data: dict) -> dict:
    """
    Classify a completed test run and return a structured analysis report.

    Args:
        data: Dict containing four keys:

              ``"monitor"``  — report dict returned by ``monitor_page()``.
              ``"persona"``  — persona name string used in the test run.
              ``"payloads"`` — selector → value dict from ``generate_payloads()``.
              ``"result"``   — executor result dict from ``run_test()``.

              Any key may be absent; the function degrades gracefully.

    Returns:
        Analysis dict with the shape::

            {
                "persona":   str,
                "findings": [
                    {
                        "category":    str,   # classification label
                        "severity":    str,   # "low" | "medium" | "high" | "critical"
                        "description": str,
                        "evidence":    list[str],   # concrete observations
                    }
                ],
                "verdict":   str,   # worst-severity category, or "no_issue_detected"
                "has_issues": bool,
            }
    """
    monitor  = data.get("monitor",  {})
    persona  = data.get("persona",  "")
    payloads = data.get("payloads", {})
    result   = data.get("result",   {})

    findings: list[dict] = []

    # Run each rule; append a finding dict if the rule fires
    _check_xss(monitor, persona, payloads, result, findings)
    _check_sql_injection(monitor, persona, payloads, result, findings)
    _check_duplicate_submission(monitor, persona, result, findings)
    _check_validation_weakness(monitor, persona, payloads, result, findings)

    # If nothing fired, emit a clean-bill-of-health entry
    if not findings:
        findings.append(_make_finding(
            category    = "no_issue_detected",
            severity    = "info",
            description = "No anomalies were detected for this test run.",
            evidence    = [],
        ))

    verdict   = _worst_verdict(findings)
    has_issues = verdict != "no_issue_detected"

    return {
        "persona":    persona,
        "findings":   findings,
        "verdict":    verdict,
        "has_issues": has_issues,
    }


# ---------------------------------------------------------------------------
# Rule implementations
# ---------------------------------------------------------------------------

def _check_xss(
    monitor:  dict,
    persona:  str,
    payloads: dict,
    result:   dict,
    findings: list[dict],
) -> None:
    """
    Rule: Possible XSS

    Fires when ALL of the following hold:
      1. The persona is "attacker" (XSS payloads were intentionally sent).
      2. At least one payload value contains an XSS marker string.
      3. EITHER a JavaScript alert dialog was captured by the monitor
         OR an XSS reflection keyword appears in the error indicators.

    Args:
        monitor:  Monitor report dict.
        persona:  Persona name string.
        payloads: Selector → value payload dict.
        result:   Executor result dict.
        findings: Mutable list; a finding is appended if the rule fires.
    """
    if persona != "attacker":
        return

    # Condition 2 — find which payload values contain XSS markers
    xss_payloads_sent = _payloads_matching(payloads, _XSS_PAYLOAD_MARKERS)
    if not xss_payloads_sent:
        return

    evidence: list[str] = [f"XSS payload sent: {p}" for p in xss_payloads_sent[:3]]

    # Condition 3a — JS alert fired (strongest signal)
    alerts = monitor.get("alerts", [])
    if alerts:
        for alert in alerts:
            evidence.append(f"JS {alert['type']} dialog fired: {alert['message']!r}")
        findings.append(_make_finding(
            category    = "possible_xss",
            severity    = "critical",
            description = (
                "An XSS payload triggered a JavaScript dialog. "
                "The application may be reflecting unsanitised input."
            ),
            evidence = evidence,
        ))
        return

    # Condition 3b — XSS keyword reflected in page text
    error_indicators = result.get("error_indicators", [])
    reflected = [
        kw for kw in _XSS_REFLECTION_KEYWORDS
        if any(kw in ind for ind in error_indicators)
    ]
    if reflected:
        evidence.append(f"XSS-related text found on page: {reflected}")
        findings.append(_make_finding(
            category    = "possible_xss",
            severity    = "high",
            description = (
                "An XSS payload was sent and XSS-related content appeared "
                "in the post-submission page. Input may not be sanitised."
            ),
            evidence = evidence,
        ))


def _check_sql_injection(
    monitor:  dict,
    persona:  str,
    payloads: dict,
    result:   dict,
    findings: list[dict],
) -> None:
    """
    Rule: Possible SQL Injection

    Fires when ALL of the following hold:
      1. The persona is "attacker".
      2. At least one payload value contains a SQL injection marker.
      3. EITHER a 5xx server error was recorded by the monitor
         OR a DB-error keyword appears in the error indicators.

    Args:
        monitor:  Monitor report dict.
        persona:  Persona name string.
        payloads: Selector → value payload dict.
        result:   Executor result dict.
        findings: Mutable list; a finding is appended if the rule fires.
    """
    if persona != "attacker":
        return

    sql_payloads_sent = _payloads_matching(payloads, _SQL_PAYLOAD_MARKERS)
    if not sql_payloads_sent:
        return

    evidence: list[str] = [f"SQL payload sent: {p}" for p in sql_payloads_sent[:3]]

    # Condition 3a — server threw a 5xx (database crash / unhandled exception)
    server_errors = monitor.get("server_errors", [])
    if server_errors:
        for err in server_errors[:3]:
            evidence.append(
                f"HTTP {err['status']} on {err['method']} {err['url']}"
            )
        findings.append(_make_finding(
            category    = "possible_sql_injection",
            severity    = "critical",
            description = (
                "A SQL injection payload triggered a server error (5xx). "
                "The server may be processing raw SQL input."
            ),
            evidence = evidence,
        ))
        return

    # Condition 3b — DB-error keyword visible on the page
    error_indicators = result.get("error_indicators", [])
    db_keywords = [
        kw for kw in _SQL_ERROR_KEYWORDS
        if any(kw in ind for ind in error_indicators)
    ]
    if db_keywords:
        evidence.append(f"DB-related error text found on page: {db_keywords}")
        findings.append(_make_finding(
            category    = "possible_sql_injection",
            severity    = "high",
            description = (
                "A SQL injection payload was sent and database-related error "
                "text appeared in the page response. "
                "SQL errors may be leaking to the client."
            ),
            evidence = evidence,
        ))


def _check_duplicate_submission(
    monitor:  dict,
    persona:  str,
    result:   dict,
    findings: list[dict],
) -> None:
    """
    Rule: Duplicate Submission Risk

    Fires when ALL of the following hold:
      1. The persona is "impatient_user".
      2. The executor fired more than one submit click.
      3. The final HTTP status code is 2xx (server accepted all requests)
         AND no redirect to a deduplicated page was observed.

    Args:
        monitor:  Monitor report dict.
        persona:  Persona name string.
        result:   Executor result dict.
        findings: Mutable list; a finding is appended if the rule fires.
    """
    if persona != "impatient_user":
        return

    submit_clicks = result.get("submit_clicks", 1)
    if submit_clicks <= 1:
        return

    status_code = result.get("status_code")
    if status_code is None or not (200 <= status_code < 300):
        return

    # Check whether the page redirected to a clear success / dedup URL
    final_url = result.get("final_url", "")
    dedup_signals = ("success", "thank", "confirm", "done", "receipt")
    redirected_to_dedup = any(signal in final_url.lower() for signal in dedup_signals)

    if not redirected_to_dedup:
        findings.append(_make_finding(
            category    = "duplicate_submission_risk",
            severity    = "medium",
            description = (
                f"The form was submitted {submit_clicks} times rapidly and "
                f"the server responded HTTP {status_code} without an obvious "
                "deduplication redirect. Multiple identical records may have "
                "been created."
            ),
            evidence = [
                f"submit_clicks={submit_clicks}",
                f"status_code={status_code}",
                f"final_url={final_url!r}",
            ],
        ))


def _check_validation_weakness(
    monitor:  dict,
    persona:  str,
    payloads: dict,
    result:   dict,
    findings: list[dict],
) -> None:
    """
    Rule: Validation Weakness

    Fires when ALL of the following hold:
      1. The persona is "copy_paster".
      2. At least one payload exceeds ``_LARGE_PAYLOAD_THRESHOLD`` characters.
      3. The server did NOT return a 4xx status code and no error indicator
         was found on the resulting page — meaning it silently accepted
         oversized / malformed input.

    Args:
        monitor:  Monitor report dict.
        persona:  Persona name string.
        payloads: Selector → value payload dict.
        result:   Executor result dict.
        findings: Mutable list; a finding is appended if the rule fires.
    """
    if persona != "copy_paster":
        return

    # Find oversized payloads that were sent
    large_fields = [
        (sel, len(val))
        for sel, val in payloads.items()
        if len(str(val)) > _LARGE_PAYLOAD_THRESHOLD
    ]
    if not large_fields:
        return

    evidence: list[str] = [
        f"Field {sel!r}: {length} characters sent"
        for sel, length in large_fields[:5]
    ]

    # Did the server reject it? A 4xx means validation is working.
    status_code = result.get("status_code")
    has_client_error = status_code is not None and 400 <= status_code < 500

    # Did the page surface a visible error?
    has_error_text = bool(result.get("error_indicators"))

    # Did the monitor catch a 4xx?
    http_errors = monitor.get("http_errors", [])
    monitor_caught_rejection = any(
        400 <= err.get("status", 0) < 500 for err in http_errors
    )

    if not has_client_error and not has_error_text and not monitor_caught_rejection:
        findings.append(_make_finding(
            category    = "validation_weakness",
            severity    = "medium",
            description = (
                "Oversized input was accepted without a validation error. "
                "The server may be missing length or encoding constraints."
            ),
            evidence = evidence + [
                f"status_code={status_code}",
                "No HTTP 4xx returned, no error text detected on page.",
            ],
        ))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _payloads_matching(payloads: dict, markers: frozenset[str]) -> list[str]:
    """
    Return payload values that contain at least one marker from *markers*.

    Args:
        payloads: Selector → value dict.
        markers:  Set of lowercase substrings to search for.

    Returns:
        List of matching value strings (de-duplicated, preserving order).
    """
    seen:  set[str]  = set()
    found: list[str] = []

    for value in payloads.values():
        lower = str(value).lower()
        if any(marker in lower for marker in markers):
            if value not in seen:
                seen.add(value)
                found.append(value)

    return found


def _make_finding(
    category:    str,
    severity:    str,
    description: str,
    evidence:    list[str],
) -> dict:
    """
    Build a standardised finding dict.

    Args:
        category:    Classification label string.
        severity:    One of "info" | "low" | "medium" | "high" | "critical".
        description: Human-readable explanation.
        evidence:    List of concrete observation strings.

    Returns:
        Finding dict.
    """
    return {
        "category":    category,
        "severity":    severity,
        "description": description,
        "evidence":    evidence,
    }


# Severity ordering for verdict calculation
_SEVERITY_RANK: dict[str, int] = {
    "info":     0,
    "low":      1,
    "medium":   2,
    "high":     3,
    "critical": 4,
}


def _worst_verdict(findings: list[dict]) -> str:
    """
    Return the category of the finding with the highest severity.

    If only a ``no_issue_detected`` finding exists, that is returned as-is.

    Args:
        findings: List of finding dicts.

    Returns:
        Category string of the most severe finding.
    """
    if not findings:
        return "no_issue_detected"

    return max(
        findings,
        key=lambda f: _SEVERITY_RANK.get(f.get("severity", "info"), 0),
    )["category"]


# ---------------------------------------------------------------------------
# CLI convenience
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    import json

    from form_detector     import detect_forms        # noqa: PLC0415
    from form_analyzer     import analyze_form        # noqa: PLC0415
    from persona_engine    import decide_persona      # noqa: PLC0415
    from payload_generator import generate_payloads   # noqa: PLC0415
    from test_executor     import run_test            # noqa: PLC0415
    from monitor           import monitor_page        # noqa: PLC0415
    from playwright.sync_api import sync_playwright   # noqa: PLC0415

    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    print(f"\nRunning full pipeline on: {target}\n")

    raw_forms = detect_forms(target)
    if not raw_forms:
        print("No forms found.")
        sys.exit(0)

    for raw in raw_forms:
        form     = decide_persona(analyze_form(raw))
        payloads = generate_payloads(form)

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=False)
            page    = browser.new_page()
            monitor = monitor_page(page)
            result  = run_test(target, form, payloads)
            browser.close()

        analysis = analyze_result({
            "monitor":  monitor,
            "persona":  form["persona"]["name"],
            "payloads": payloads,
            "result":   result,
        })

        print(json.dumps(analysis, indent=2))
        print("-" * 60)
