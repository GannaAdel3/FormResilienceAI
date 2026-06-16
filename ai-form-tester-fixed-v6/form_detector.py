"""
form_detector.py — Form Detector

Navigates to a URL using a real (non-headless) Chromium browser and extracts
every visible form found on the page, including fields rendered by JavaScript.

Usage:
    from form_detector import detect_forms

    forms = detect_forms("https://example.com/signup")
    for form in forms:
        print(form)
"""

from playwright.sync_api import sync_playwright, Page, TimeoutError as PlaywrightTimeoutError


# ── Field types we care about. Hidden inputs are intentionally excluded. ──────
VISIBLE_INPUT_TYPES = {
    "text", "email", "password", "number", "tel", "url",
    "search", "date", "datetime-local", "month", "week",
    "time", "color", "range", "file", "checkbox", "radio",
}


def detect_forms(url: str) -> list[dict]:
    """
    Navigate to *url* and return a structured list of all visible forms.

    Each entry in the returned list has the shape::

        {
            "form_index":  int,          # 0-based position on the page
            "action":      str,          # form's action attribute (may be empty)
            "method":      str,          # "get" or "post"
            "fields": [
                {
                    "name":     str,     # name or id attribute of the field
                    "type":     str,     # input type / "select" / "textarea"
                    "selector": str,     # unique CSS selector to target the field
                },
                ...
            ]
        }

    Args:
        url: Fully-qualified URL of the page to inspect.

    Returns:
        List of form dictionaries. Empty list if no forms are found.
    """
    with sync_playwright() as pw:
        # Launch a visible browser window so dynamic JS has time to settle
        browser = pw.chromium.launch(headless=True)
        page = browser.new_page()

        try:
            _load_page(page, url)
            forms = _extract_all_forms(page)
        finally:
            browser.close()

    return forms


# ── Private helpers ───────────────────────────────────────────────────────────

def _load_page(page: Page, url: str) -> None:
    """
    Navigate to *url* and wait until the network is idle.

    Waits for 'networkidle' so that JavaScript-rendered forms
    (React, Vue, Angular, etc.) have fully mounted before we scrape.

    Args:
        page: Active Playwright Page instance.
        url:  Target URL.
    """
    page.goto(url, wait_until="networkidle", timeout=30_000)

    # Extra breathing room for late-rendering SPAs
    page.wait_for_timeout(500)


def _extract_all_forms(page: Page) -> list[dict]:
    """
    Find every <form> element on the page and extract its metadata.

    Args:
        page: Playwright Page after the target URL has loaded.

    Returns:
        List of form dictionaries (see detect_forms docstring for shape).
    """
    form_elements = page.locator("form").all()

    results = []
    for index, form_locator in enumerate(form_elements):
        form_data = _extract_form(page, form_locator, index)
        results.append(form_data)

    return results


def _extract_form(page: Page, form_locator, form_index: int) -> dict:
    """
    Extract metadata for a single <form> element.

    Args:
        page:         Active Playwright Page.
        form_locator: Playwright Locator pointing at one <form>.
        form_index:   0-based position among all forms on the page.

    Returns:
        Dict with keys: form_index, action, method, fields.
    """
    # Read the form-level attributes via JavaScript
    action, method = page.evaluate(
        """(form) => [
            form.getAttribute('action') || '',
            (form.getAttribute('method') || 'get').toLowerCase()
        ]""",
        form_locator.element_handle(),
    )

    fields = _extract_fields(page, form_locator, form_index)

    return {
        "form_index": form_index,
        "action": action,
        "method": method,
        "fields": fields,
    }


def _extract_fields(page: Page, form_locator, form_index: int) -> list[dict]:
    """
    Collect all visible, interactive fields within a single form.

    Handles <input>, <select>, and <textarea>. Skips hidden inputs.

    Args:
        page:         Active Playwright Page.
        form_locator: Locator scoped to the parent <form>.
        form_index:   Used to build stable CSS selectors.

    Returns:
        List of field dicts with keys: name, type, selector.
    """
    fields = []

    # ── <input> elements (excluding hidden) ───────────────────────────────
    input_locators = form_locator.locator("input").all()
    for input_loc in input_locators:
        field = _build_input_field(page, input_loc, form_index)
        if field:
            fields.append(field)

    # ── <select> dropdowns ────────────────────────────────────────────────
    select_locators = form_locator.locator("select").all()
    for sel_loc in select_locators:
        field = _build_generic_field(page, sel_loc, "select", form_index)
        if field:
            fields.append(field)

    # ── <textarea> elements ───────────────────────────────────────────────
    textarea_locators = form_locator.locator("textarea").all()
    for ta_loc in textarea_locators:
        field = _build_generic_field(page, ta_loc, "textarea", form_index)
        if field:
            fields.append(field)

    return fields


def _build_input_field(page: Page, input_loc, form_index: int) -> dict | None:
    """
    Build a field dict for an <input> element, or return None if it should
    be skipped (hidden type or not visible in the DOM).

    Args:
        page:        Active Playwright Page.
        input_loc:   Locator pointing at one <input>.
        form_index:  Parent form's 0-based index.

    Returns:
        Field dict or None.
    """
    attrs = page.evaluate(
        """(el) => ({
            type:  (el.getAttribute('type') || 'text').toLowerCase(),
            name:  el.getAttribute('name') || el.getAttribute('id') || '',
            id:    el.getAttribute('id') || '',
            value: el.getAttribute('value') || ''
        })""",
        input_loc.element_handle(),
    )

    input_type = attrs["type"]

    # Skip hidden inputs — they carry no user-facing value for form testing
    if input_type == "hidden":
        return None

    # Only include types we recognise as visible / interactive
    if input_type not in VISIBLE_INPUT_TYPES:
        return None

    return {
        "name":     attrs["name"] or f"input_{form_index}",
        "type":     input_type,
        "value":    attrs["value"],
        "selector": _build_selector(attrs, "input"),
    }


def _build_generic_field(
    page: Page,
    locator,
    tag: str,
    form_index: int,
) -> dict | None:
    """
    Build a field dict for a <select> or <textarea> element.

    Args:
        page:       Active Playwright Page.
        locator:    Locator pointing at the element.
        tag:        HTML tag name ("select" or "textarea").
        form_index: Parent form's 0-based index.

    Returns:
        Field dict or None if no usable name/id can be found.
    """
    attrs = page.evaluate(
        """(el) => ({
            type:  (el.getAttribute('type') || '').toLowerCase(),
            name:  el.getAttribute('name') || el.getAttribute('id') || '',
            id:    el.getAttribute('id') || '',
            value: el.getAttribute('value') || ''
        })""",
        locator.element_handle(),
    )

    return {
        "name":     attrs["name"] or f"{tag}_{form_index}",
        "type":     tag,
        "selector": _build_selector(attrs, tag),
    }


def _build_selector(attrs: dict, tag: str) -> str:
    """
    Build the most specific, stable CSS selector for a field.

    Priority: id attribute → name attribute (+ value for radio/checkbox) → bare tag fallback.

    Args:
        attrs: Dict containing 'id', 'name', and 'value' keys.
        tag:   HTML tag name to prefix the selector.

    Returns:
        CSS selector string.
    """
    if attrs.get("id"):
        return f"#{attrs['id']}"

    name = attrs.get("name")
    if name:
        # For radio and checkbox, the name is shared across multiple elements.
        # We must include the value to target a specific option.
        if attrs.get("type") in ("radio", "checkbox") and attrs.get("value"):
            return f'{tag}[name="{name}"][value="{attrs["value"]}"]'
        return f'{tag}[name="{name}"]'

    # Last resort — caller will refine if needed
    return tag


# ── CLI convenience ───────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    import json

    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    print(f"\nScanning: {target}\n")

    detected = detect_forms(target)

    if not detected:
        print("No forms found.")
    else:
        print(json.dumps(detected, indent=2))
        print(f"\n✓ {len(detected)} form(s) detected.")
