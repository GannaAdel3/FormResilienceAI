"""
main.py — Agent Controller

Entry point for the AI-powered web form testing agent.
Orchestrates the full pipeline for every form found on a target page:

    detect → analyze → persona → payload → execute+monitor → analyze → report → summary

Usage:
    python main.py https://example.com/login
    python main.py                           # prompts for URL interactively
"""

from __future__ import annotations

import sys

from playwright.sync_api import sync_playwright

from form_detector      import detect_forms
from form_analyzer      import analyze_form
from persona_engine     import decide_persona
from payload_generator  import generate_all_payloads, MAX_ROUNDS
from test_executor      import run_test
from monitor            import monitor_page
from result_analyzer    import analyze_result
from report             import print_report, print_summary_report


# ---------------------------------------------------------------------------
# Severity rank for sorting summary findings
# ---------------------------------------------------------------------------

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


# ---------------------------------------------------------------------------
# Top-level orchestrator
# ---------------------------------------------------------------------------

def run_agent(url: str) -> None:
    """
    Run the full testing pipeline against every form found at *url*.
    Opens one browser session shared across all forms and all rounds.
    Prints a summary report after all rounds complete.
    """
    print(f"\n[agent] Starting scan: {url}")

    # Step 1: Detect forms
    print("[agent] Step 1 — Detecting forms ...")
    raw_forms = detect_forms(url)

    if not raw_forms:
        print("[agent] No forms found on the page. Exiting.")
        return

    print(f"[agent] Found {len(raw_forms)} form(s).\n")

    # All round analyses collected here for the final summary
    all_analyses: list[dict] = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=False)

        for raw_form in raw_forms:
            page = browser.new_page()
            try:
                form_analyses = _process_form(url, raw_form, page)
                all_analyses.extend(form_analyses)
            finally:
                page.close()

        browser.close()

    # Final summary across all forms and all rounds
    print_summary_report(all_analyses, url)


# ---------------------------------------------------------------------------
# Per-form pipeline
# ---------------------------------------------------------------------------

def _process_form(url: str, raw_form: dict, page) -> list[dict]:
    """
    Run the full pipeline for a single detected form.
    Returns list of analysis dicts — one per round — for the summary.
    """
    idx = raw_form.get("form_index", 0)
    print(f"{'─' * 60}")
    print(f"[agent] Processing form {idx} ...")

    # Step 2: Analyze form
    print(f"[agent] Step 2 — Analyzing form {idx} ...")
    analyzed = analyze_form(raw_form)
    print(f"[agent]   form_type  : {analyzed.get('form_type', 'unknown')}")
    print(f"[agent]   field count: {len(analyzed.get('fields', []))}")

    # Step 3: Decide persona
    print("[agent] Step 3 — Selecting persona ...")
    with_persona = decide_persona(analyzed)
    persona_name = with_persona["persona"]["name"]
    print(f"[agent]   persona    : {persona_name}")
    print(f"[agent]   reason     : {with_persona['persona']['reason']}")

    # Step 4: Generate all payload rounds
    print("[agent] Step 4 — Generating payloads ...")
    all_cases = generate_all_payloads(with_persona)
    total_rounds = len(all_cases)

    # ── Print rounds breakdown ────────────────────────────────────────────
    _print_rounds_breakdown(persona_name, all_cases)

    # Steps 5–8: One full cycle per round
    round_analyses: list[dict] = []

    for case in all_cases:
        meta      = case.pop("_meta", {})
        round_num = meta.get("round", "?")
        total     = meta.get("total_rounds", "?")
        label     = meta.get("label", "")
        payloads  = {k: v for k, v in case.items()}

        print(f"\n[agent] ── Round {round_num}/{total}: {label}")

        # Steps 5+6: Monitor + execute
        live_monitor   = monitor_page(page)
        exec_result    = run_test(url, with_persona, payloads, page=page)
        monitor_report = dict(live_monitor)

        print(f"[agent]   status  : {exec_result.get('status_code')}")

        # Step 7: Analyze
        analysis = analyze_result({
            "monitor":  monitor_report,
            "persona":  persona_name,
            "payloads": payloads,
            "result":   exec_result,
        })

        # Enrich for report
        analysis["url"]         = url
        analysis["form_type"]   = analyzed.get("form_type", "unknown")
        analysis["form_index"]  = idx
        analysis["fields"]      = analyzed.get("fields", [])
        analysis["payloads"]    = payloads
        analysis["monitor"]     = monitor_report
        analysis["exec_result"] = exec_result
        analysis["round"]       = f"{round_num}/{total}"
        analysis["round_label"] = label

        # Step 8: Per-round report
        print(f"[agent] Step 8 — Report for round {round_num}:\n")
        print_report(analysis)

        round_analyses.append(analysis)

    return round_analyses


# ---------------------------------------------------------------------------
# Rounds breakdown printer
# ---------------------------------------------------------------------------

def _print_rounds_breakdown(persona_name: str, all_cases: list[dict]) -> None:
    """
    Print a clear table showing how many rounds will run and what each covers.
    Called right after payload generation so the user knows what to expect.
    """
    total = len(all_cases)

    print(f"\n[agent]   ┌─ Rounds breakdown for persona: {persona_name}")
    print(f"[agent]   │  Total rounds : {total}  (MAX_ROUNDS = {MAX_ROUNDS})")
    print(f"[agent]   │")

    # Group rounds by payload_type if present, else show all individually
    seen_types: dict[str, int] = {}
    for case in all_cases:
        # _meta was already popped in the loop — peek at the original list copy
        meta  = case.get("_meta", {})
        ptype = meta.get("payload_type", "general")
        seen_types[ptype] = seen_types.get(ptype, 0) + 1

    if seen_types:
        for ptype, count in seen_types.items():
            print(f"[agent]   │  {ptype:<20}: {count} round(s)")
    else:
        print(f"[agent]   │  {persona_name:<20}: {total} round(s)")

    print(f"[agent]   └{'─' * 40}")

    # List each round label
    print(f"[agent]   Rounds queued:")
    for case in all_cases:
        meta = case.get("_meta", {})
        r    = meta.get("round", "?")
        lbl  = meta.get("label", "")
        print(f"[agent]     Round {r:>2} — {lbl}")
    print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    if len(sys.argv) >= 2:
        target = sys.argv[1]
    else:
        try:
            target = input("Enter target URL: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[agent] Aborted.")
            sys.exit(0)

    if not target:
        print("[agent] No URL provided. Exiting.")
        sys.exit(1)

    if not target.startswith(("http://", "https://")):
        print("[agent] URL must start with http:// or https://")
        sys.exit(1)

    run_agent(target)


if __name__ == "__main__":
    main()