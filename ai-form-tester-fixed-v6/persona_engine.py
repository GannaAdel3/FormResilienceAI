"""
persona_engine.py — Persona Engine

Assigns a single testing persona to an analyzed form based on deterministic,
rule-based inspection of the form's type and field composition.

Three personas are supported:

  attacker      — Targets forms that handle credentials or sensitive data.
                  Injects OWASP payloads (SQLi, XSS, command injection, etc.).

  copy_paster   — Targets forms with large free-text or textarea fields.
                  Submits oversized strings and special-character payloads.

  impatient_user — Targets simple, low-risk forms.
                   Fires multiple rapid submissions with minimal valid input.

Usage:
    from form_analyzer import analyze_form
    from form_detector import detect_forms
    from persona_engine import decide_persona

    for raw in detect_forms("https://example.com"):
        analyzed = analyze_form(raw)
        result   = decide_persona(analyzed)
        print(result["persona"]["name"])
        print(result["persona"]["payloads"])
"""

from __future__ import annotations


# ---------------------------------------------------------------------------
# Payload libraries
# Each list is intentionally minimal — extend by appending entries.
# ---------------------------------------------------------------------------

# OWASP Top-10-inspired injection strings
_ATTACKER_PAYLOADS: list[str] = [
    # SQL Injection
    "' OR '1'='1",
    "' OR '1'='1' --",
    "' OR 1=1--",
    "admin'--",
    "' UNION SELECT null, null--",
    # XSS
    "<script>alert('xss')</script>",
    '"><img src=x onerror=alert(1)>',
    "javascript:alert(document.cookie)",
    # Command Injection
    "; ls -la",
    "| cat /etc/passwd",
    "&& whoami",
    # Path Traversal
    "../../etc/passwd",
    "../../../windows/system32/drivers/etc/hosts",
    # LDAP / NoSQL Injection
    "*)(uid=*))(|(uid=*",
    '{"$gt": ""}',
]

# Oversized and special-character strings for stress / boundary testing
_COPY_PASTER_PAYLOADS: list[str] = [
    # Very long ASCII string (2 000 chars)
    "A" * 2_000,
    # Unicode stress
    "ñ" * 500 + "中文" * 100 + "العربية" * 50,
    # Special characters
    "!@#$%^&*()_+-=[]{}|;':\",./<>?\\`~",
    # Whitespace abuse
    "   " * 200,
    "\t\n\r" * 100,
    # Emoji flood
    "😀" * 300,
    # Null bytes and control chars
    "\x00" * 50,
    "\x01\x02\x03\x04\x05",
    # Long email-shaped string
    ("a" * 250) + "@" + ("b" * 250) + ".com",
]

# Minimal valid-looking inputs sent in rapid succession
_IMPATIENT_USER_PAYLOADS: list[str] = [
    "test",
    "test.user.123@gmail.com",
    "Test1234",
    "Hello World",
    "foo",
    "bar",
    "1",
    "0",
    " ",           # single space — common edge case
    "Test",
]


# ---------------------------------------------------------------------------
# Persona definitions
# ---------------------------------------------------------------------------

# Each persona is a plain dict; no class overhead needed for a rule engine.
_PERSONAS: dict[str, dict] = {
    "attacker": {
        "name":        "attacker",
        "description": "Injects OWASP payloads targeting auth and sensitive fields.",
        "behavior":    "injection",
        "payloads":    _ATTACKER_PAYLOADS,
    },
    "copy_paster": {
        "name":        "copy_paster",
        "description": "Floods text fields with oversized and special-character input.",
        "behavior":    "overflow",
        "payloads":    _COPY_PASTER_PAYLOADS,
    },
    "impatient_user": {
        "name":        "impatient_user",
        "description": "Fires rapid repeated submissions with minimal valid input.",
        "behavior":    "rapid_submit",
        "payloads":    _IMPATIENT_USER_PAYLOADS,
    },
}

# ---------------------------------------------------------------------------
# Decision thresholds
# ---------------------------------------------------------------------------

# A form with this many textarea / large-text fields is handed to copy_paster
_COPY_PASTER_TEXTAREA_THRESHOLD: int = 1

# Field classifications that make a form interesting to the attacker
_ATTACKER_TRIGGER_CLASSIFICATIONS: frozenset[str] = frozenset({
    "password", "email",
})

# Form types that always route to the attacker persona
_ATTACKER_TRIGGER_FORM_TYPES: frozenset[str] = frozenset({
    "login", "registration",
})


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def decide_persona(form: dict) -> dict:
    """
    Assign the most appropriate testing persona to an analyzed form.

    The returned dict is a shallow copy of *form* with one new top-level key:

    ``"persona"`` — a dict with the shape::

        {
            "name":        str,   # "attacker" | "copy_paster" | "impatient_user"
            "description": str,
            "behavior":    str,
            "payloads":    list[str],
            "reason":      str,   # human-readable explanation of the decision
        }

    Decision priority
    -----------------
    1. **attacker**       — form_type is "login" or "registration",
                           OR any field is classified as "password" or "email".
    2. **copy_paster**    — form has at least one "textarea" field,
                           OR has more free-text fields than structured fields.
    3. **impatient_user** — all other forms (simple, unknown, or low-risk).

    Args:
        form: An analyzed form dict as returned by ``form_analyzer.analyze_form()``.
              Must contain ``"form_type"`` and a ``"fields"`` list where each
              field has a ``"classification"`` key.

    Returns:
        Enriched form dict with ``"persona"`` added.
    """
    persona_key, reason = _select_persona(form)
    persona = {**_PERSONAS[persona_key], "reason": reason}

    return {**form, "persona": persona}


# ---------------------------------------------------------------------------
# Private decision logic
# ---------------------------------------------------------------------------

def _select_persona(form: dict) -> tuple[str, str]:
    """
    Apply the priority rules and return (persona_key, reason).

    Args:
        form: Analyzed form dict.

    Returns:
        Tuple of (persona name string, human-readable reason string).
    """
    form_type  = form.get("form_type", "unknown")
    fields     = form.get("fields", [])

    classifications = _collect_classifications(fields)

    # --- Rule 1: attacker ---
    attacker_result = _check_attacker(form_type, classifications)
    if attacker_result:
        return "attacker", attacker_result

    # --- Rule 2: copy_paster ---
    copy_paster_result = _check_copy_paster(classifications, fields)
    if copy_paster_result:
        return "copy_paster", copy_paster_result

    # --- Rule 3: impatient_user (default) ---
    return "impatient_user", _build_impatient_reason(form_type, classifications)


def _collect_classifications(fields: list[dict]) -> list[str]:
    """
    Extract the classification label from every field in the form.

    Args:
        fields: List of classified field dicts.

    Returns:
        Ordered list of classification strings (e.g. ["email", "password", "text"]).
    """
    return [f.get("classification", "text") for f in fields]


def _check_attacker(form_type: str, classifications: list[str]) -> str | None:
    """
    Return a reason string if the attacker persona should be used, else None.

    Triggers:
      - form_type is "login" or "registration"  (high-value credential target)
      - any field is classified as "password" or "email"

    Args:
        form_type:       Inferred form purpose string.
        classifications: List of field classification labels.

    Returns:
        Non-empty reason string on match, None otherwise.
    """
    # Form-type trigger
    if form_type in _ATTACKER_TRIGGER_FORM_TYPES:
        return (
            f'form_type="{form_type}" is a high-value credential target; '
            "injecting OWASP payloads."
        )

    # Field-level trigger — any sensitive field is enough
    sensitive = [c for c in classifications if c in _ATTACKER_TRIGGER_CLASSIFICATIONS]
    if sensitive:
        return (
            f"Sensitive field classification(s) detected: {sensitive}; "
            "injecting OWASP payloads."
        )

    return None


def _check_copy_paster(
    classifications: list[str],
    fields: list[dict],
) -> str | None:
    """
    Return a reason string if the copy_paster persona should be used, else None.

    Triggers:
      - at least one field is classified as "textarea"
      - OR free-text fields (text + textarea) outnumber structured fields
        (email, password, number)

    Args:
        classifications: List of field classification labels.
        fields:          Full field dicts (unused beyond classifications, kept
                         for potential future attribute inspection).

    Returns:
        Non-empty reason string on match, None otherwise.
    """
    textarea_count  = classifications.count("textarea")
    free_text_count = classifications.count("text") + textarea_count
    structured_count = sum(
        1 for c in classifications if c in ("email", "password", "number")
    )

    # checkbox and radio fields are interactive controls, not text inputs.
    # A form that contains only checkboxes must NOT trigger copy_paster.
    non_text_control_count = sum(
        1 for c in classifications if c in ("checkbox", "radio", "select")
    )
    all_fields_count = len(classifications)
    only_controls = (
        non_text_control_count == all_fields_count and all_fields_count > 0
    )

    # Direct textarea trigger (not applicable if all fields are controls)
    if textarea_count >= _COPY_PASTER_TEXTAREA_THRESHOLD and not only_controls:
        return (
            f"{textarea_count} textarea field(s) found; "
            "flooding with oversized and special-character input."
        )

    # Majority free-text trigger — skip if the form is checkbox/radio only
    if free_text_count > structured_count and free_text_count > 0 and not only_controls:
        return (
            f"Free-text fields ({free_text_count}) outnumber "
            f"structured fields ({structured_count}); "
            "flooding with oversized and special-character input."
        )

    return None


def _build_impatient_reason(form_type: str, classifications: list[str]) -> str:
    """
    Build a descriptive reason string for the impatient_user default.

    Args:
        form_type:       Inferred form purpose string.
        classifications: List of field classification labels.

    Returns:
        Human-readable reason string.
    """
    field_summary = ", ".join(classifications) if classifications else "no fields"
    return (
        f'form_type="{form_type}" with fields [{field_summary}] '
        "matches no high-risk pattern; applying rapid repeated submissions."
    )


# ---------------------------------------------------------------------------
# CLI convenience
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    import json

    from form_detector import detect_forms      # noqa: PLC0415
    from form_analyzer import analyze_form      # noqa: PLC0415

    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    print(f"\nRunning persona engine on: {target}\n")

    for raw in detect_forms(target):
        analyzed = analyze_form(raw)
        result   = decide_persona(analyzed)

        # Print only the persona summary, not the full payload list
        summary = {
            "form_index": result["form_index"],
            "form_type":  result["form_type"],
            "persona": {
                "name":        result["persona"]["name"],
                "behavior":    result["persona"]["behavior"],
                "reason":      result["persona"]["reason"],
                "payload_count": len(result["persona"]["payloads"]),
            },
        }
        print(json.dumps(summary, indent=2))
        print("-" * 60)