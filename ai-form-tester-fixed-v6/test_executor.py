"""
test_executor.py — Test Executor

Drives a real Chromium browser (headless=False) to fill and submit a form
using the payloads and persona assigned upstream in the pipeline.

run_test() accepts an optional *page* argument. When the caller (main.py)
passes an already-open Page, no new playwright context is created — this
avoids the "nested sync_playwright" error. When called standalone (CLI),
it opens its own context as a fallback.

Persona-specific behaviors
--------------------------
  impatient_user  — Fills fields normally, then clicks submit multiple times rapidly.
  copy_paster     — Pastes oversized values via JS (bypasses slow char-by-char typing).
  attacker        — Fills with OWASP payloads, submits once, captures every signal.
"""

from __future__ import annotations

from playwright.sync_api import (
    sync_playwright,
    Page,
    TimeoutError as PlaywrightTimeoutError,
)


# ---------------------------------------------------------------------------
# Tuning constants
# ---------------------------------------------------------------------------

_PAGE_LOAD_TIMEOUT: int = 30_000   # ms — wait for networkidle on navigation
_ELEMENT_TIMEOUT:   int = 10_000   # ms — wait for a selector to become visible
_RAPID_CLICK_DELAY: int = 150      # ms — gap between impatient_user clicks
_RAPID_CLICK_COUNT: int = 5        # how many rapid clicks impatient_user fires
_POST_SUBMIT_WAIT:  int = 2_000    # ms — settle time after final submission

_SUBMIT_SELECTORS: list[str] = [
    "button[type='submit']",
    "input[type='submit']",
    "button:has-text('Submit')",
    "button:has-text('Login')",
    "button:has-text('Sign in')",
    "button:has-text('Register')",
    "button:has-text('Send')",
    "form button",
]

_ERROR_INDICATORS: list[str] = [
    "error", "invalid", "incorrect", "failed", "wrong",
    "required", "too long", "not allowed", "forbidden",
    "sql", "syntax", "exception", "stack trace", "undefined",
]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def run_test(url: str, form: dict, payloads: dict, page: Page | None = None) -> dict:
    """
    Navigate to *url*, fill *form* fields with *payloads*, submit, and
    return a result dictionary describing what happened.

    Args:
        url:      Fully-qualified URL of the page containing the form.
        form:     Enriched form dict (output of decide_persona / analyze_form).
        payloads: Selector → value mapping produced by generate_payloads().
        page:     Optional already-open Playwright Page. When provided, no new
                  playwright context is created (avoids nested-context errors).
                  When None, a new context is opened and closed automatically.

    Returns:
        Result dict with keys: persona, form_index, status_code, final_url,
        page_title, error_indicators, has_errors, fields_filled,
        submit_clicks, exception.
    """
    if page is not None:
        # Caller owns the browser — just run on the provided page
        return _execute(page, url, form, payloads)

    # Standalone mode — open and close our own browser session
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        _page   = browser.new_page()
        try:
            result = _execute(_page, url, form, payloads)
        except Exception as exc:            # noqa: BLE001
            result = _empty_result(form)
            result["exception"] = str(exc)
        finally:
            browser.close()
    return result


# ---------------------------------------------------------------------------
# Core execution logic
# ---------------------------------------------------------------------------

def _execute(page: Page, url: str, form: dict, payloads: dict) -> dict:
    """
    Full execution pipeline for one test run.

    Steps: navigate → fill fields → submit (persona behaviour) → capture state.
    """
    persona_name = form.get("persona", {}).get("name", "impatient_user")
    result       = _empty_result(form)

    try:
        _navigate(page, url)

        filled_count = _fill_all_fields(page, form, payloads, persona_name)
        result["fields_filled"] = filled_count

        submit_selector         = _find_submit_button(page)
        status_code, clicks     = _submit_with_persona(page, submit_selector, persona_name)
        result["submit_clicks"] = clicks
        result["status_code"]   = status_code

        page.wait_for_timeout(_POST_SUBMIT_WAIT)
        result["final_url"]  = page.url
        result["page_title"] = page.title()

        errors = _scan_for_errors(page)
        result["error_indicators"] = errors
        result["has_errors"]       = bool(errors)

    except Exception as exc:                # noqa: BLE001
        result["exception"] = str(exc)

    return result


# ---------------------------------------------------------------------------
# Navigation
# ---------------------------------------------------------------------------

def _navigate(page: Page, url: str) -> None:
    """Navigate to *url* and wait for networkidle."""
    page.goto(url, wait_until="networkidle", timeout=_PAGE_LOAD_TIMEOUT)
    page.wait_for_timeout(500)  # extra buffer for SPA hydration


# ---------------------------------------------------------------------------
# Field filling
# ---------------------------------------------------------------------------

def _fill_all_fields(
    page: Page,
    form: dict,
    payloads: dict,
    persona_name: str,
) -> int:
    """Fill every field in *form* with its matching payload. Returns count filled."""
    filled = 0
    for field in form.get("fields", []):
        selector = field.get("selector", "")
        value    = payloads.get(selector, "")
        if not selector or value == "":
            continue
        if _fill_field(page, field, value, persona_name):
            filled += 1
    return filled


def _fill_field(page: Page, field: dict, value: str, persona_name: str) -> bool:
    """
    Fill one form field. Returns True on success, False on error.

    copy_paster uses JS injection for large values; everyone else uses fill().
    """
    selector       = field.get("selector", "")
    classification = field.get("classification", "text")

    try:
        locator = page.locator(selector)
        locator.wait_for(state="visible", timeout=_ELEMENT_TIMEOUT)

        if classification in ("checkbox", "radio"):
            if value == "checked":
                locator.check()
                return True
            return False

        if classification == "select":
            locator.select_option(index=1)
            return True

        if persona_name == "copy_paster":
            _paste_via_js(page, selector, value)
        else:
            locator.fill(value)

        return True

    except (PlaywrightTimeoutError, Exception):  # noqa: BLE001
        return False


def _paste_via_js(page: Page, selector: str, value: str) -> None:
    """Set an input value instantly via JS and fire input/change events."""
    page.evaluate(
        """([sel, val]) => {
            const el = document.querySelector(sel);
            if (!el) return;
            const nativeSetter = Object.getOwnPropertyDescriptor(
                window.HTMLInputElement.prototype, 'value'
            );
            if (nativeSetter && nativeSetter.set) {
                nativeSetter.set.call(el, val);
            } else {
                el.value = val;
            }
            el.dispatchEvent(new Event('input',  { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
        }""",
        [selector, value],
    )


# ---------------------------------------------------------------------------
# Submit button discovery
# ---------------------------------------------------------------------------

def _find_submit_button(page: Page) -> str:
    """Return the first visible submit selector from _SUBMIT_SELECTORS."""
    for selector in _SUBMIT_SELECTORS:
        try:
            locator = page.locator(selector)
            if locator.count() > 0 and locator.first.is_visible():
                return selector
        except Exception:           # noqa: BLE001
            continue
    return _SUBMIT_SELECTORS[0]


# ---------------------------------------------------------------------------
# Persona-specific submit behavior
# ---------------------------------------------------------------------------

def _submit_with_persona(
    page: Page,
    submit_selector: str,
    persona_name: str,
) -> tuple[int | None, int]:
    """Dispatch to the correct submit strategy. Returns (status_code, click_count)."""
    strategies = {
        "impatient_user": _submit_impatient,
        "copy_paster":    _submit_single,
        "attacker":       _submit_single,
    }
    return strategies.get(persona_name, _submit_single)(page, submit_selector)


def _submit_impatient(page: Page, submit_selector: str) -> tuple[int | None, int]:
    """Click submit _RAPID_CLICK_COUNT times with _RAPID_CLICK_DELAY ms between each."""
    status = None
    clicks = 0
    try:
        locator = page.locator(submit_selector)
        locator.wait_for(state="visible", timeout=_ELEMENT_TIMEOUT)
        for _ in range(_RAPID_CLICK_COUNT):
            try:
                with page.expect_response(lambda r: r.status >= 100) as resp_info:  # noqa: B023
                    locator.click(timeout=_ELEMENT_TIMEOUT)
                status = resp_info.value.status
            except Exception:       # noqa: BLE001
                pass
            clicks += 1
            page.wait_for_timeout(_RAPID_CLICK_DELAY)
    except PlaywrightTimeoutError:
        pass
    return status, clicks


def _submit_single(page: Page, submit_selector: str) -> tuple[int | None, int]:
    """Click submit once and capture the HTTP status."""
    status = None
    try:
        locator = page.locator(submit_selector)
        locator.wait_for(state="visible", timeout=_ELEMENT_TIMEOUT)
        with page.expect_response(lambda r: r.status >= 100) as resp_info:
            locator.click(timeout=_ELEMENT_TIMEOUT)
        try:
            status = resp_info.value.status
        except Exception:           # noqa: BLE001
            pass
    except PlaywrightTimeoutError:
        pass
    return status, 1


# ---------------------------------------------------------------------------
# Post-submission analysis
# ---------------------------------------------------------------------------

def _scan_for_errors(page: Page) -> list[str]:
    """Return sorted list of error indicator keywords found in page body text."""
    try:
        body_text = page.locator("body").inner_text().lower()
    except Exception:               # noqa: BLE001
        return []
    return sorted({ind for ind in _ERROR_INDICATORS if ind in body_text})


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _empty_result(form: dict) -> dict:
    """Return a zeroed-out result dict pre-populated with form identity fields."""
    return {
        "persona":          form.get("persona", {}).get("name", "unknown"),
        "form_index":       form.get("form_index", 0),
        "status_code":      None,
        "final_url":        "",
        "page_title":       "",
        "error_indicators": [],
        "has_errors":       False,
        "fields_filled":    0,
        "submit_clicks":    0,
        "exception":        "",
    }


# ---------------------------------------------------------------------------
# CLI convenience
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    import json

    from form_detector     import detect_forms      # noqa: PLC0415
    from form_analyzer     import analyze_form      # noqa: PLC0415
    from persona_engine    import decide_persona    # noqa: PLC0415
    from payload_generator import generate_payloads # noqa: PLC0415

    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    print(f"\nRunning test executor on: {target}\n")

    raw_forms = detect_forms(target)
    if not raw_forms:
        print("No forms found.")
        sys.exit(0)

    for raw in raw_forms:
        form     = decide_persona(analyze_form(raw))
        payloads = generate_payloads(form)
        result   = run_test(target, form, payloads)   # opens its own browser
        print(json.dumps(result, indent=2))
        print("-" * 60)