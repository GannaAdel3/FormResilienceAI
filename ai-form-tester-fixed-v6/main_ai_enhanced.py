"""
main_ai_enhanced.py — AI-Enhanced Agent Controller

Extended version of main.py that integrates AI-powered analysis throughout the pipeline.
Provides intelligent form understanding, enhanced persona selection, and AI-generated insights.

Usage:
    python main_ai_enhanced.py https://example.com/login --api-key YOUR_GEMINI_API_KEY
    python main_ai_enhanced.py https://example.com/login --use-ai  # Uses GOOGLE_API_KEY env var
"""

from __future__ import annotations

import sys
import os
import argparse
import logging
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

from playwright.sync_api import sync_playwright

from form_detector import detect_forms
from form_analyzer import analyze_form
from persona_engine import decide_persona
from payload_generator import generate_all_payloads, MAX_ROUNDS
from test_executor import run_test
from monitor import monitor_page
from result_analyzer import analyze_result
from report import print_report, print_summary_report

# AI Integration modules
from ai_integration import AIEnhancedPipeline

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="[%(name)s] %(levelname)s: %(message)s",
)
logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Severity rank for sorting summary findings
# ─────────────────────────────────────────────────────────────────────────────

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


# ─────────────────────────────────────────────────────────────────────────────
# Top-level orchestrator with AI enhancement
# ─────────────────────────────────────────────────────────────────────────────


def run_agent_with_ai(
    url: str,
    api_key: str | None = None,
    use_ai: bool = True,
) -> None:
    """
    Run the full testing pipeline with AI enhancement against every form found at *url*.

    Args:
        url: Target URL to scan.
        api_key: Optional Gemini API key. If None, uses GOOGLE_API_KEY env var.
        use_ai: Whether to enable AI features (default: True).
    """
    print(f"\n[agent] Starting AI-enhanced scan: {url}")
    if use_ai:
        print("[agent] AI enhancement: ENABLED")
    else:
        print("[agent] AI enhancement: DISABLED")

    # Initialize AI pipeline
    ai_pipeline = AIEnhancedPipeline(api_key=api_key, enable_ai=use_ai)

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
                form_analyses = _process_form_with_ai(
                    url,
                    raw_form,
                    page,
                    ai_pipeline,
                )
                all_analyses.extend(form_analyses)
            finally:
                page.close()

        browser.close()

    # Final summary across all forms and all rounds
    print_summary_report(all_analyses, url)


# ─────────────────────────────────────────────────────────────────────────────
# Per-form pipeline with AI enhancement
# ─────────────────────────────────────────────────────────────────────────────


def _process_form_with_ai(
    url: str,
    raw_form: dict,
    page,
    ai_pipeline: AIEnhancedPipeline,
) -> list[dict]:
    """
    Run the full pipeline for a single detected form with AI enhancement.

    Args:
        url: Target URL.
        raw_form: Raw form dict from form_detector.
        page: Playwright page object.
        ai_pipeline: AIEnhancedPipeline instance.

    Returns:
        List of analysis dicts — one per round — for the summary.
    """
    idx = raw_form.get("form_index", 0)
    print(f"{'─' * 60}")
    print(f"[agent] Processing form {idx} ...")

    # Step 2: Analyze form
    print(f"[agent] Step 2 — Analyzing form {idx} ...")
    analyzed = analyze_form(raw_form)
    print(f"[agent]   form_type  : {analyzed.get('form_type', 'unknown')}")
    print(f"[agent]   field count: {len(analyzed.get('fields', []))}")

    # Step 2a: AI-Enhanced form analysis
    if ai_pipeline.enable_ai:
        print("[agent] Step 2a — AI-enhanced form analysis ...")
        analyzed = ai_pipeline.enhance_form(analyzed)
        if "ai_analysis" in analyzed:
            ai_data = analyzed["ai_analysis"]
            print(f"[agent]   AI form purpose: {ai_data.get('form_purpose', 'N/A')}")
            print(f"[agent]   AI risk level  : {ai_data.get('risk_level', 'N/A')}")
            if ai_data.get("security_concerns"):
                print(f"[agent]   AI concerns    : {', '.join(ai_data['security_concerns'][:2])}")

    # Step 3: Decide persona
    print("[agent] Step 3 — Selecting persona ...")
    with_persona = decide_persona(analyzed)
    persona_name = with_persona["persona"]["name"]
    print(f"[agent]   persona    : {persona_name}")
    print(f"[agent]   reason     : {with_persona['persona']['reason']}")

    # Step 3a: AI-Enhanced persona recommendation
    if ai_pipeline.enable_ai:
        print("[agent] Step 3a — AI persona recommendation ...")
        with_persona = ai_pipeline.enhance_persona(with_persona)
        if "ai_persona_recommendation" in with_persona:
            ai_rec = with_persona["ai_persona_recommendation"]
            print(f"[agent]   AI recommendation: {ai_rec.get('recommended_persona', 'N/A')}")
            print(f"[agent]   AI confidence   : {ai_rec.get('confidence', 0):.2%}")

    # Step 4: Generate all payload rounds
    print("[agent] Step 4 — Generating payloads ...")
    all_cases = generate_all_payloads(with_persona)
    total_rounds = len(all_cases)

    # ── Print rounds breakdown ────────────────────────────────────────────
    _print_rounds_breakdown(persona_name, all_cases)

    # Steps 5–8: One full cycle per round
    round_analyses: list[dict] = []

    for case in all_cases:
        meta = case.pop("_meta", {})
        round_num = meta.get("round", "?")
        total = meta.get("total_rounds", "?")
        label = meta.get("label", "")
        payloads = {k: v for k, v in case.items()}

        print(f"\n[agent] ── Round {round_num}/{total}: {label}")

        # Steps 5+6: Monitor + execute
        live_monitor = monitor_page(page)
        exec_result = run_test(url, with_persona, payloads, page=page)
        monitor_report = dict(live_monitor)

        print(f"[agent]   status  : {exec_result.get('status_code')}")

        # Step 7: Analyze
        analysis = analyze_result({
            "monitor": monitor_report,
            "persona": persona_name,
            "payloads": payloads,
            "result": exec_result,
        })

        # Step 7a: AI-Enhanced findings explanation
        if ai_pipeline.enable_ai and analysis.get("findings"):
            print("[agent] Step 7a — AI findings explanation ...")
            analysis = ai_pipeline.enhance_analysis(analysis)
            if analysis.get("ai_insights"):
                ai_insights = analysis["ai_insights"]
                if ai_insights.get("risk_summary"):
                    print(f"[agent]   AI risk summary: {ai_insights['risk_summary'][:80]}...")

        # Enrich for report
        analysis["url"] = url
        analysis["form_type"] = analyzed.get("form_type", "unknown")
        analysis["form_index"] = idx
        analysis["fields"] = analyzed.get("fields", [])
        analysis["payloads"] = payloads
        analysis["monitor"] = monitor_report
        analysis["exec_result"] = exec_result
        analysis["round"] = f"{round_num}/{total}"
        analysis["round_label"] = label

        # Step 8: Per-round report
        print(f"[agent] Step 8 — Report for round {round_num}:\n")
        print_report(analysis)

        round_analyses.append(analysis)

    return round_analyses


# ─────────────────────────────────────────────────────────────────────────────
# Rounds breakdown printer
# ─────────────────────────────────────────────────────────────────────────────


def _print_rounds_breakdown(persona_name: str, all_cases: list[dict]) -> None:
    """
    Print a clear table showing how many rounds will run and what each covers.
    """
    total = len(all_cases)

    print(f"\n[agent]   ┌─ Rounds breakdown for persona: {persona_name}")
    print(f"[agent]   │  Total rounds : {total}  (MAX_ROUNDS = {MAX_ROUNDS})")
    print(f"[agent]   │")

    # Group rounds by payload_type if present
    seen_types: dict[str, int] = {}
    for case in all_cases:
        meta = case.get("_meta", {})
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
        r = meta.get("round", "?")
        lbl = meta.get("label", "")
        print(f"[agent]     Round {r:>2} — {lbl}")
    print()


# ─────────────────────────────────────────────────────────────────────────────
# Entry point with argument parsing
# ─────────────────────────────────────────────────────────────────────────────


def main() -> None:
    """Main entry point with CLI argument parsing."""
    parser = argparse.ArgumentParser(
        description="AI-Enhanced Web Form Testing Agent",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main_ai_enhanced.py https://example.com/login
  python main_ai_enhanced.py https://example.com/login --use-ai
  python main_ai_enhanced.py https://example.com/login --api-key YOUR_KEY
  python main_ai_enhanced.py https://example.com/login --no-ai
        """,
    )

    parser.add_argument(
        "url",
        nargs="?",
        help="Target URL to scan (optional; will prompt if not provided)",
    )
    parser.add_argument(
        "--api-key",
        type=str,
        help="Gemini API key (defaults to GOOGLE_API_KEY env var)",
    )
    parser.add_argument(
        "--use-ai",
        action="store_true",
        default=True,
        help="Enable AI enhancement (default: True)",
    )
    parser.add_argument(
        "--no-ai",
        action="store_false",
        dest="use_ai",
        help="Disable AI enhancement",
    )

    args = parser.parse_args()

    # Get target URL
    target = args.url
    if not target:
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

    # Get API key
    api_key = args.api_key or os.getenv("GOOGLE_API_KEY")
    if args.use_ai and not api_key:
        print("[agent] Warning: AI features enabled but no API key found.")
        print("[agent] Set GOOGLE_API_KEY environment variable or use --api-key")
        print("[agent] Continuing without AI enhancement...\n")
        args.use_ai = False

    # Run agent
    run_agent_with_ai(target, api_key=api_key, use_ai=args.use_ai)


if __name__ == "__main__":
    main()
