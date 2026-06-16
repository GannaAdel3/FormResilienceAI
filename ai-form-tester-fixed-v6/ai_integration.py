"""
ai_integration.py — AI Integration Layer

Seamlessly integrates AI-powered analysis into the existing form testing pipeline.
Enhances form_analyzer, persona_engine, and result_analyzer with AI capabilities.

Usage:
    from ai_integration import enhance_form_analysis, enhance_persona_selection
    
    # Enhance form analysis with AI
    enhanced_form = enhance_form_analysis(raw_form, api_key="...")
    
    # Get AI-assisted persona recommendation
    persona_result = enhance_persona_selection(analyzed_form, api_key="...")
    
    # Enhance findings with AI explanations
    enriched_findings = enhance_findings_explanation(findings, form_data, api_key="...")
"""

from __future__ import annotations

import logging
from typing import Optional

from ai_form_analyzer import AIFormAnalyzer

logger = logging.getLogger(__name__)


def enhance_form_analysis(
    raw_form: dict,
    api_key: Optional[str] = None,
    use_ai: bool = True,
) -> dict:
    """
    Enhance raw form analysis with AI insights.

    Args:
        raw_form: Raw form dict from form_detector.
        api_key: Optional Gemini API key.
        use_ai: Whether to use AI enhancement (default: True).

    Returns:
        Form dict with AI analysis added if available.
    """
    if not use_ai:
        return raw_form

    analyzer = AIFormAnalyzer(api_key=api_key)
    if not analyzer.available:
        logger.debug("AI analyzer not available, returning raw form")
        return raw_form

    return analyzer.analyze_form_with_ai(raw_form)


def enhance_persona_selection(
    analyzed_form: dict,
    api_key: Optional[str] = None,
    use_ai: bool = True,
    fallback_persona: Optional[dict] = None,
) -> dict:
    """
    Enhance persona selection with AI recommendation.

    Args:
        analyzed_form: Form dict with form_type and fields (from form_analyzer).
        api_key: Optional Gemini API key.
        use_ai: Whether to use AI enhancement (default: True).
        fallback_persona: Fallback persona dict if AI is unavailable.

    Returns:
        Form dict with enhanced persona selection:
        {
            ...original form...
            "persona": {...},
            "ai_persona_recommendation": {
                "recommended_persona": str,
                "confidence": float,
                "reasoning": str,
                "alternative_personas": list[str],
            }
        }
    """
    if not use_ai:
        return analyzed_form

    analyzer = AIFormAnalyzer(api_key=api_key)
    if not analyzer.available:
        logger.debug("AI analyzer not available for persona selection")
        return analyzed_form

    try:
        recommendation = analyzer.recommend_persona(analyzed_form)
        return {
            **analyzed_form,
            "ai_persona_recommendation": recommendation,
        }
    except Exception as e:
        logger.error(f"Failed to get AI persona recommendation: {e}")
        return analyzed_form


def enhance_findings_explanation(
    findings: list[dict],
    form_data: dict,
    api_key: Optional[str] = None,
    use_ai: bool = True,
    context: Optional[str] = None,
) -> dict:
    """
    Enhance security findings with AI-generated explanations.

    Args:
        findings: List of finding dicts from result_analyzer.
        form_data: Form data dict.
        api_key: Optional Gemini API key.
        use_ai: Whether to use AI enhancement (default: True).
        context: Optional additional context for explanation.

    Returns:
        Dict with AI-enhanced explanations:
        {
            "findings": list[dict],  # original findings
            "ai_explanations": {
                "explanations": dict[str, str],
                "remediation_suggestions": list[str],
                "risk_summary": str,
            }
        }
    """
    if not use_ai or not findings:
        return {
            "findings": findings,
            "ai_explanations": {
                "explanations": {},
                "remediation_suggestions": [],
                "risk_summary": "",
            },
        }

    analyzer = AIFormAnalyzer(api_key=api_key)
    if not analyzer.available:
        logger.debug("AI analyzer not available for findings explanation")
        return {
            "findings": findings,
            "ai_explanations": {
                "explanations": {},
                "remediation_suggestions": [],
                "risk_summary": "",
            },
        }

    try:
        explanations = analyzer.explain_findings(findings, form_data, context)
        return {
            "findings": findings,
            "ai_explanations": explanations,
        }
    except Exception as e:
        logger.error(f"Failed to get AI findings explanation: {e}")
        return {
            "findings": findings,
            "ai_explanations": {
                "explanations": {},
                "remediation_suggestions": [],
                "risk_summary": "",
            },
        }


def create_enhanced_analysis_report(
    analysis: dict,
    api_key: Optional[str] = None,
    use_ai: bool = True,
) -> dict:
    """
    Create an enhanced analysis report with AI insights.

    Enriches the standard analysis dict with AI-powered explanations and recommendations.

    Args:
        analysis: Standard analysis dict from result_analyzer.analyze_result().
        api_key: Optional Gemini API key.
        use_ai: Whether to use AI enhancement (default: True).

    Returns:
        Enhanced analysis dict with AI insights:
        {
            ...original analysis...
            "ai_insights": {
                "explanations": dict[str, str],
                "remediation_suggestions": list[str],
                "risk_summary": str,
            }
        }
    """
    if not use_ai:
        return {**analysis, "ai_insights": None}

    analyzer = AIFormAnalyzer(api_key=api_key)
    if not analyzer.available:
        return {**analysis, "ai_insights": None}

    try:
        findings = analysis.get("findings", [])
        form_data = {
            "form_type": analysis.get("form_type", "unknown"),
            "fields": analysis.get("fields", []),
        }

        ai_explanations = analyzer.explain_findings(findings, form_data)
        return {
            **analysis,
            "ai_insights": ai_explanations,
        }
    except Exception as e:
        logger.error(f"Failed to create enhanced analysis report: {e}")
        return {**analysis, "ai_insights": None}


# ─────────────────────────────────────────────────────────────────────────────
# Pipeline integration helpers
# ─────────────────────────────────────────────────────────────────────────────


class AIEnhancedPipeline:
    """
    Wrapper class for the form testing pipeline with AI enhancement.
    Provides a clean interface for integrating AI into the existing workflow.
    """

    def __init__(self, api_key: Optional[str] = None, enable_ai: bool = True):
        """
        Initialize the AI-enhanced pipeline.

        Args:
            api_key: Optional Gemini API key.
            enable_ai: Whether to enable AI features (default: True).
        """
        self.api_key = api_key
        self.enable_ai = enable_ai
        self.analyzer = AIFormAnalyzer(api_key=api_key) if enable_ai else None

    def enhance_form(self, raw_form: dict) -> dict:
        """Enhance raw form with AI analysis."""
        return enhance_form_analysis(raw_form, self.api_key, self.enable_ai)

    def enhance_persona(self, analyzed_form: dict) -> dict:
        """Enhance persona selection with AI recommendation."""
        return enhance_persona_selection(analyzed_form, self.api_key, self.enable_ai)

    def enhance_findings(
        self,
        findings: list[dict],
        form_data: dict,
        context: Optional[str] = None,
    ) -> dict:
        """Enhance findings with AI explanations."""
        return enhance_findings_explanation(
            findings,
            form_data,
            self.api_key,
            self.enable_ai,
            context,
        )

    def enhance_analysis(self, analysis: dict) -> dict:
        """Create enhanced analysis report with AI insights."""
        return create_enhanced_analysis_report(analysis, self.api_key, self.enable_ai)
