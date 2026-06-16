"""
monitor.py — Page Monitor

Attaches lightweight Playwright event listeners to a Page object and
collects runtime signals: console errors, HTTP errors, 5xx responses,
page crashes, and JavaScript dialog alerts.

Only errors on the SAME ORIGIN as the target page are counted toward
the issue total — third-party CDN, analytics, and ad-network 4xx
responses are recorded but flagged as "third_party" and excluded from
the summary counts that drive the agent's verdict.

Usage:
    from monitor import monitor_page

    live_monitor = monitor_page(page)   # attach before navigation
    # ... run test ...
    report = dict(live_monitor)         # snapshot after test
"""

from __future__ import annotations

from urllib.parse import urlparse
from playwright.sync_api import Page, ConsoleMessage, Response


# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------

_SEVERITY_ORDER = ("info", "warning", "error", "critical")

def _max_severity(a: str, b: str) -> str:
    return a if _SEVERITY_ORDER.index(a) >= _SEVERITY_ORDER.index(b) else b


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def monitor_page(page: Page) -> dict:
    """
    Attach event listeners to *page* and return a live report dict.

    Only same-origin HTTP errors count toward summary totals.
    Third-party errors (analytics, fonts, ads) are captured but do NOT
    increment issue counters — they are stored under "third_party_errors".

    Returns a live dict that is mutated in-place as events arrive.

    Shape::

        {
            "origin":             str,          # scheme+host of the target page
            "console_errors":     [...],
            "http_errors":        [...],        # same-origin 4xx/5xx only
            "server_errors":      [...],        # same-origin 5xx only
            "third_party_errors": [...],        # cross-origin 4xx/5xx (info only)
            "page_crashes":       [...],
            "alerts":             [...],
            "summary": {
                "total_issues":       int,
                "has_errors":         bool,
                "severity":           str,
                "console_count":      int,
                "http_error_count":   int,
                "server_error_count": int,
                "crash_count":        int,
                "alert_count":        int,
            }
        }
    """
    report: dict = {
        "origin":             "",           # filled on first response
        "console_errors":     [],
        "http_errors":        [],
        "server_errors":      [],
        "third_party_errors": [],
        "page_crashes":       [],
        "alerts":             [],
        "summary": {
            "total_issues":       0,
            "has_errors":         False,
            "severity":           "info",
            "console_count":      0,
            "http_error_count":   0,
            "server_error_count": 0,
            "crash_count":        0,
            "alert_count":        0,
        },
    }

    # ── Helpers ───────────────────────────────────────────────────────────

    def _origin_of(url: str) -> str:
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}"

    def _is_same_origin(response_url: str) -> bool:
        """True when the response comes from the same host as the page."""
        page_origin = report["origin"]
        if not page_origin:
            return True  # origin not set yet — assume same-origin
        return _origin_of(response_url) == page_origin

    # ── Event handlers ────────────────────────────────────────────────────

    def _on_console(msg: ConsoleMessage) -> None:
        """
        Record browser console warn/error messages — same-origin only.

        Console errors from third-party scripts (analytics, ads, tracking)
        are silently discarded. We identify them by their source location:
        if the script URL does not belong to the page origin, it is noise.

        When origin is not yet known (very early messages), we keep the
        message and let it through rather than silently dropping it.
        """
        level = msg.type
        if level not in ("warning", "error"):
            return

        location = msg.location.get("url", "") if msg.location else ""

        # Drop messages whose source script is on a different origin.
        # We also check the message text itself — some trackers log errors
        # that mention a third-party URL as the subject (e.g. "Loading image
        # from linkedin.com violated CSP"). We drop those too.
        page_origin = report["origin"]
        if page_origin:
            location_origin = _origin_of(location) if location else ""
            is_third_party_script = (
                location_origin != ""
                and location_origin != page_origin
            )
            # Message text mentions a known tracker/ad domain
            third_party_domains = (
                "linkedin.com", "google.com", "googletagmanager.com",
                "googlesyndication.com", "doubleclick.net", "facebook.com",
                "twitter.com", "snap.licdn.com", "px.ads", "gtag",
                "analytics", "pagead",
            )
            text_mentions_third_party = any(
                d in msg.text for d in third_party_domains
            )

            if is_third_party_script or text_mentions_third_party:
                # Store for transparency but do NOT count as an issue
                report.setdefault("third_party_console", []).append({
                    "level":    level,
                    "text":     msg.text[:120],
                    "location": location,
                })
                return  # <-- skip bump_summary

        severity = "error" if level == "error" else "warning"
        report["console_errors"].append({
            "level":    level,
            "text":     msg.text,
            "location": location,
        })
        _bump_summary(report, "console_count", severity)

    def _on_response(response: Response) -> None:
        """
        Record HTTP errors — only same-origin errors count toward summary.

        Third-party 4xx/5xx (fonts, analytics, ads) are stored separately
        and do NOT affect the issue count or severity verdict.
        """
        status = response.status
        url    = response.url
        method = response.request.method

        # Capture the page's origin from the first response we see
        if not report["origin"]:
            report["origin"] = _origin_of(url)

        if status < 400:
            return  # 2xx / 3xx — not an error

        severity   = "critical" if status >= 500 else "error"
        same_origin = _is_same_origin(url)

        entry = {"url": url, "status": status, "method": method, "severity": severity}

        if same_origin:
            # This is a real error on the site under test
            report["http_errors"].append(entry)
            _bump_summary(report, "http_error_count", severity)

            if status >= 500:
                report["server_errors"].append(
                    {"url": url, "status": status, "method": method}
                )
                _bump_summary(report, "server_error_count", "critical")
        else:
            # Third-party noise — record for transparency, don't count
            report["third_party_errors"].append(entry)

    def _on_page_error(error: Exception) -> None:
        """Record uncaught JavaScript exceptions."""
        report["page_crashes"].append({
            "message": str(error),
            "stack":   getattr(error, "__traceback__", "") or "",
        })
        _bump_summary(report, "crash_count", "critical")

    def _on_dialog(dialog) -> None:
        """Intercept and auto-dismiss JS dialogs; record their content."""
        report["alerts"].append({
            "type":    dialog.type,
            "message": dialog.message,
        })
        _bump_summary(report, "alert_count", "warning")
        try:
            dialog.dismiss()
        except Exception:   # noqa: BLE001
            pass

    # ── Register listeners ────────────────────────────────────────────────

    page.on("console",   _on_console)
    page.on("response",  _on_response)
    page.on("pageerror", _on_page_error)
    page.on("dialog",    _on_dialog)

    return report


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _bump_summary(report: dict, counter_key: str, severity: str) -> None:
    """Increment a counter and escalate the worst-severity tracker."""
    summary = report["summary"]
    summary[counter_key] = summary.get(counter_key, 0) + 1
    summary["severity"]  = _max_severity(summary["severity"], severity)
    summary["total_issues"] = (
        summary["console_count"]
        + summary["http_error_count"]
        + summary["server_error_count"]
        + summary["crash_count"]
        + summary["alert_count"]
    )
    summary["has_errors"] = summary["total_issues"] > 0


# ---------------------------------------------------------------------------
# CLI convenience
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys, json
    from playwright.sync_api import sync_playwright  # noqa: PLC0415

    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    print(f"\nMonitoring: {target}\n")

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=False)
        page    = browser.new_page()
        report  = monitor_page(page)
        page.goto(target, wait_until="networkidle", timeout=30_000)
        page.wait_for_timeout(2_000)
        browser.close()

    print(json.dumps(report, indent=2, default=str))
    print(f"\n✓ Done — {report['summary']['total_issues']} same-origin issue(s).")