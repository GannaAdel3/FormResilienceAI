"""
form_analyzer.py — Form Analyzer

Enhances raw form dicts produced by form_detector with two layers of
rule-based classification:

  1. Field classification  — assigns a semantic role to every field
                             (email, password, text, textarea, number).

  2. Form classification   — infers the overall purpose of the form
                             (login, registration, contact, unknown).

All rules are deterministic keyword/type lookups — no ML, no external calls.

Usage:
    from form_detector import detect_forms
    from form_analyzer import analyze_form

    for raw_form in detect_forms("https://example.com/signup"):
        enriched = analyze_form(raw_form)
        print(enriched["form_type"])
        for field in enriched["fields"]:
            print(field["name"], "→", field["classification"])
"""


# ---------------------------------------------------------------------------
# Keyword tables used by the classification rules
# ---------------------------------------------------------------------------

# Maps a field classification label → keywords that, when found in a field's
# name or type, indicate that classification.
# Order matters only within each list; the lookup stops at first match.
_FIELD_KEYWORDS: dict[str, list[str]] = {
    "email":    ["email", "e-mail", "mail"],
    "password": ["password", "passwd", "pass", "pwd", "secret"],
    "number":   ["number", "num", "qty", "quantity", "amount",
                 "count", "age", "zip", "postal", "phone", "tel"],
    # "textarea" and "text" are resolved by type, not keywords (see below)
}

# Maps a form classification label → keywords looked for in the union of all
# field names inside that form.
_FORM_KEYWORDS: dict[str, list[str]] = {
    "login": [
        "login", "log-in", "signin", "sign-in",
        "username", "user_name", "password", "passwd", "pwd",
    ],
    "registration": [
        "register", "signup", "sign-up", "registration",
        "confirm_password", "confirmpassword", "password_confirm",
        "first_name", "firstname", "last_name", "lastname",
        "dob", "birthdate", "birth_date",
    ],
    "contact": [
        "contact", "message", "subject", "enquiry", "inquiry",
        "feedback", "comment", "body", "your_name", "full_name",
    ],
}

# A login form must have a password field but NOT a confirm-password field
# (that would make it a registration form).
_CONFIRM_PASSWORD_HINTS = {
    "confirm_password", "confirmpassword", "password_confirm",
    "password2", "retype_password", "repeat_password",
}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def analyze_form(form: dict) -> dict:
    """
    Classify every field and the form itself, then return an enriched copy.

    The returned dict is a shallow copy of *form* with two additions:
      - Each field dict gains a ``"classification"`` key.
      - The top-level dict gains a ``"form_type"`` key.

    Args:
        form: A raw form dict as returned by ``form_detector.detect_forms()``.
              Expected shape::

                  {
                      "form_index": int,
                      "action":     str,
                      "method":     str,
                      "fields": [
                          {"name": str, "type": str, "selector": str},
                          ...
                      ]
                  }

    Returns:
        Enriched form dict with ``"form_type"`` and per-field
        ``"classification"`` keys added.
    """
    # Classify each field independently
    classified_fields = [_classify_field(f) for f in form.get("fields", [])]

    # Infer form purpose from the full set of classified fields
    form_type = _classify_form(classified_fields, form)

    # Return an enriched copy; never mutate the caller's dict
    return {
        **form,
        "fields":    classified_fields,
        "form_type": form_type,
    }


# ---------------------------------------------------------------------------
# Field classification
# ---------------------------------------------------------------------------

def _classify_field(field: dict) -> dict:
    """
    Add a ``"classification"`` key to *field* and return the enriched copy.

    Classification priority
    -----------------------
    1. ``textarea`` type  → always classified as "textarea".
    2. HTML ``type`` attribute check for ``email``, ``password``, ``number``
       (the browser already knows the semantics).
    3. Keyword scan of the field's ``name`` attribute against
       ``_FIELD_KEYWORDS`` for email, password, number.
    4. Default → ``"text"``.

    Args:
        field: One field dict from the raw form.

    Returns:
        Copy of *field* with ``"classification"`` added.
    """
    html_type  = field.get("type", "text").lower()
    field_name = field.get("name", "").lower()

    classification = _determine_field_classification(html_type, field_name)

    return {**field, "classification": classification}


def _determine_field_classification(html_type: str, field_name: str) -> str:
    """
    Apply the priority rules and return the classification string.

    Args:
        html_type:  Lowercase value of the field's HTML ``type`` attribute.
        field_name: Lowercase value of the field's ``name``/``id`` attribute.

    Returns:
        One of: ``"email"``, ``"password"``, ``"number"``,
        ``"textarea"``, ``"text"``.
    """
    # Rule 1 — textarea is unambiguous by tag name
    if html_type == "textarea":
        return "textarea"

    # Rule 2 — checkbox and radio are non-text interactive controls;
    # classifying them as "text" would cause copy_paster to treat a
    # checkbox-only form as a free-text flood target.
    if html_type in ("checkbox", "radio"):
        return html_type  # "checkbox" or "radio"

    # Rule 3 — trust the HTML type attribute for typed inputs
    if html_type in ("email", "password", "number"):
        return html_type

    # Rule 4 — scan field name for semantic keywords
    for classification, keywords in _FIELD_KEYWORDS.items():
        if _name_matches_any(field_name, keywords):
            return classification

    # Rule 5 — generic fallback
    return "text"


def _name_matches_any(field_name: str, keywords: list[str]) -> bool:
    """
    Return True if *field_name* contains any of the given *keywords*.

    Uses substring matching so that ``"user_email"`` matches ``"email"``.

    Args:
        field_name: Lowercase field name string.
        keywords:   List of lowercase keyword strings.

    Returns:
        True on first match, False if none match.
    """
    return any(keyword in field_name for keyword in keywords)


# ---------------------------------------------------------------------------
# Form classification
# ---------------------------------------------------------------------------

def _classify_form(fields: list[dict], form: dict) -> str:
    """
    Infer the form's overall purpose from its classified fields.

    Classification priority
    -----------------------
    1. **Login**        — has a password field, no confirm-password hints,
                          and no registration-specific fields.
    2. **Registration** — has a password field AND at least one
                          confirm-password hint *or* registration keywords.
    3. **Contact**      — has a textarea or contact keywords; no password.
    4. **Unknown**      — none of the above rules fire.

    Args:
        fields: Classified field dicts (each has a ``"classification"`` key).
        form:   Original form dict (used to inspect ``action`` URL for hints).

    Returns:
        One of: ``"login"``, ``"registration"``, ``"contact"``, ``"unknown"``.
    """
    # Collect the set of normalised field names for quick lookup
    field_names: set[str] = {f.get("name", "").lower() for f in fields}

    # Collect the set of classification labels present in this form
    field_types: set[str] = {f.get("classification", "") for f in fields}

    # Also inspect the form action URL as a weak signal
    action_hint = form.get("action", "").lower()

    has_password         = "password" in field_types
    has_confirm_password = bool(field_names & _CONFIRM_PASSWORD_HINTS)
    has_textarea         = "textarea" in field_types

    # --- Rule 1: Login ---
    # A login form has exactly one password field and no confirm-password
    if has_password and not has_confirm_password:
        if not _fields_match_keywords(field_names, _FORM_KEYWORDS["registration"]):
            return "login"

    # --- Rule 2: Registration ---
    # A registration form has a password plus confirm-password or registration keywords
    if has_password and (
        has_confirm_password
        or _fields_match_keywords(field_names, _FORM_KEYWORDS["registration"])
    ):
        return "registration"

    # --- Rule 3: Contact ---
    # A contact form typically has a textarea (message) or contact keywords
    if has_textarea or _fields_match_keywords(field_names, _FORM_KEYWORDS["contact"]):
        return "contact"

    # Check the action URL as a last-resort signal
    if any(kw in action_hint for kw in ("contact", "message", "feedback")):
        return "contact"

    # --- Rule 4: Unknown ---
    return "unknown"


def _fields_match_keywords(field_names: set[str], keywords: list[str]) -> bool:
    """
    Return True if any field name contains any keyword from *keywords*.

    Args:
        field_names: Set of lowercase field name strings.
        keywords:    List of lowercase keyword strings to search for.

    Returns:
        True on first match, False if none match.
    """
    return any(
        keyword in name
        for name in field_names
        for keyword in keywords
    )


# ---------------------------------------------------------------------------
# CLI convenience — run directly to inspect a live URL
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    import json

    # Inline import so the module stays self-contained when run from CLI
    from form_detector import detect_forms  # noqa: PLC0415

    target = sys.argv[1] if len(sys.argv) > 1 else "https://example.com"
    print(f"\nAnalyzing forms on: {target}\n")

    raw_forms = detect_forms(target)

    if not raw_forms:
        print("No forms detected.")
        sys.exit(0)

    for raw in raw_forms:
        enriched = analyze_form(raw)
        print(json.dumps(enriched, indent=2))
        print("-" * 60)

    print(f"\n✓ {len(raw_forms)} form(s) analyzed.")
