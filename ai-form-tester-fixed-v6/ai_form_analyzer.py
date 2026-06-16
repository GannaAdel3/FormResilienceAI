"""
ai_form_analyzer.py — AI-Powered Form Analyzer

Enhances the rule-based form analysis with AI capabilities using Google Gemini API.
Provides intelligent form understanding, field classification, and finding explanations.

Features:
  - AI-powered form purpose detection
  - Enhanced field semantic understanding
  - Intelligent persona recommendation with reasoning
  - Human-readable vulnerability explanations
  - Fallback to rule-based analysis if AI is unavailable

Usage:
    from ai_form_analyzer import AIFormAnalyzer
    
    analyzer = AIFormAnalyzer(api_key="your-gemini-api-key")
    
    # Analyze a form with AI enhancement
    enhanced = analyzer.analyze_form_with_ai(raw_form)
    
    # Get AI-powered explanation for findings
    explanation = analyzer.explain_findings(findings, form_data)
    
    # Get AI recommendation for persona
    persona_rec = analyzer.recommend_persona(analyzed_form)
"""

from __future__ import annotations

import json
import os
import warnings
from typing import Optional
import logging

# Suppress the Google Generative AI deprecation warning
warnings.filterwarnings("ignore", category=FutureWarning, module="google.generativeai")

logger = logging.getLogger(__name__)


class AIFormAnalyzer:
    """
    AI-powered form analyzer using Google Gemini API.
    Provides enhanced form analysis beyond rule-based classification.
    """

    def __init__(self, api_key: Optional[str] = None, model: str = "gemini-2.5-flash"):
        """
        Initialize the AI Form Analyzer.

        Args:
            api_key: Google Gemini API key. If None, attempts to load from GOOGLE_API_KEY env var.
            model: Model to use (default: gemini-2.5-flash for free tier).
        """
        self.api_key = api_key or os.getenv("GOOGLE_API_KEY")
        self.model = model
        self.client = None
        self.available = False

        if self.api_key:
            try:
                import google.generativeai as genai
                genai.configure(api_key=self.api_key)
                self.client = genai
                self.available = True
                logger.info(f"AI Form Analyzer initialized with model: {model}")
            except (ImportError, Exception):
                # Silently disable AI if the package is missing or fails to initialize
                self.available = False
        else:
            # Silently disable AI if no API key is found
            self.available = False

    def analyze_form_with_ai(self, form: dict) -> dict:
        """
        Enhance form analysis with AI-powered insights.

        Args:
            form: Raw form dict from form_detector.

        Returns:
            Form dict enriched with AI analysis:
            {
                ...original form...
                "ai_analysis": {
                    "form_purpose": str,
                    "form_purpose_confidence": float,
                    "risk_level": str,  # "low" | "medium" | "high"
                    "security_concerns": list[str],
                    "field_insights": dict[str, str],  # field_name -> insight
                    "recommended_persona": str,
                    "ai_reasoning": str,
                }
            }
        """
        if not self.available:
            logger.debug("AI analysis unavailable, returning form unchanged")
            return form

        try:
            # Prepare form data for AI analysis
            form_summary = self._prepare_form_summary(form)

            # Call Gemini API
            response = self._call_gemini(
                prompt=self._build_analysis_prompt(form_summary),
                system_prompt=self._get_system_prompt_analysis(),
            )

            if response:
                ai_data = self._parse_ai_response(response)
                return {**form, "ai_analysis": ai_data}
        except Exception as e:
            logger.error(f"AI analysis failed: {e}")

        return form

    def explain_findings(
        self,
        findings: list[dict],
        form_data: dict,
        context: Optional[str] = None,
    ) -> dict:
        """
        Generate AI-powered explanations for security findings.

        Args:
            findings: List of finding dicts from result_analyzer.
            form_data: Original form data.
            context: Optional additional context.

        Returns:
            Dict with AI-generated explanations:
            {
                "explanations": dict[str, str],  # finding_category -> explanation
                "remediation_suggestions": list[str],
                "risk_summary": str,
            }
        """
        if not self.available or not findings:
            return {"explanations": {}, "remediation_suggestions": [], "risk_summary": ""}

        try:
            prompt = self._build_findings_explanation_prompt(findings, form_data, context)
            response = self._call_gemini(
                prompt=prompt,
                system_prompt=self._get_system_prompt_findings(),
            )

            if response:
                return self._parse_findings_response(response)
        except Exception as e:
            logger.error(f"Findings explanation failed: {e}")

        return {"explanations": {}, "remediation_suggestions": [], "risk_summary": ""}

    def recommend_persona(self, analyzed_form: dict) -> dict:
        """
        Get AI recommendation for testing persona.

        Args:
            analyzed_form: Form dict with form_type and fields (from form_analyzer).

        Returns:
            Dict with recommendation:
            {
                "recommended_persona": str,
                "confidence": float,
                "reasoning": str,
                "alternative_personas": list[str],
            }
        """
        if not self.available:
            return {
                "recommended_persona": "unknown",
                "confidence": 0.0,
                "reasoning": "AI unavailable",
                "alternative_personas": [],
            }

        try:
            form_summary = {
                "form_type": analyzed_form.get("form_type", "unknown"),
                "field_count": len(analyzed_form.get("fields", [])),
                "field_classifications": [
                    f.get("classification", "text") for f in analyzed_form.get("fields", [])
                ],
                "field_names": [f.get("name", "") for f in analyzed_form.get("fields", [])],
            }

            prompt = self._build_persona_prompt(form_summary)
            response = self._call_gemini(
                prompt=prompt,
                system_prompt=self._get_system_prompt_persona(),
            )

            if response:
                return self._parse_persona_response(response)
        except Exception as e:
            logger.error(f"Persona recommendation failed: {e}")

        return {
            "recommended_persona": "impatient_user",
            "confidence": 0.5,
            "reasoning": "Fallback due to AI error",
            "alternative_personas": ["attacker", "copy_paster"],
        }

    # ─────────────────────────────────────────────────────────────────────────
    # Private helper methods
    # ─────────────────────────────────────────────────────────────────────────

    def _call_gemini(self, prompt: str, system_prompt: str = "") -> Optional[str]:
        """Call Gemini API with a timeout to prevent hanging."""
        if not self.client:
            return None

        try:
            model = self.client.GenerativeModel(self.model)
            full_prompt = f"{system_prompt}\n\n{prompt}" if system_prompt else prompt
            
            # Use request_options to set a timeout (in seconds)
            # This prevents the agent from hanging indefinitely if the API is slow
            response = model.generate_content(
                full_prompt,
                request_options={"timeout": 30}
            )
            return response.text if response else None
        except Exception as e:
            logger.error(f"Gemini API call failed: {e}")
            return None

    def _prepare_form_summary(self, form: dict) -> dict:
        """Prepare a concise form summary for AI analysis."""
        fields = form.get("fields", [])
        return {
            "form_index": form.get("form_index", 0),
            "action": form.get("action", ""),
            "method": form.get("method", "GET"),
            "field_count": len(fields),
            "field_names": [f.get("name", "") for f in fields],
            "field_types": [f.get("type", "text") for f in fields],
        }

    def _build_analysis_prompt(self, form_summary: dict) -> str:
        """Build prompt for form analysis."""
        return f"""
Analyze this web form and provide security insights:

Form Summary:
- Action: {form_summary.get('action', 'N/A')}
- Method: {form_summary.get('method', 'GET')}
- Fields: {', '.join(form_summary.get('field_names', []))}
- Field Types: {', '.join(form_summary.get('field_types', []))}

Please provide a JSON response with:
{{
    "form_purpose": "brief description of what this form does",
    "form_purpose_confidence": 0.0-1.0,
    "risk_level": "low|medium|high",
    "security_concerns": ["concern1", "concern2"],
    "field_insights": {{"field_name": "insight"}},
    "recommended_persona": "attacker|copy_paster|impatient_user",
    "ai_reasoning": "explanation of analysis"
}}

Respond ONLY with valid JSON, no markdown formatting.
"""

    def _build_findings_explanation_prompt(
        self,
        findings: list[dict],
        form_data: dict,
        context: Optional[str],
    ) -> str:
        """Build prompt for findings explanation."""
        findings_text = json.dumps(findings, indent=2)
        form_text = json.dumps(
            {
                "form_type": form_data.get("form_type", "unknown"),
                "fields": [
                    {"name": f.get("name"), "classification": f.get("classification")}
                    for f in form_data.get("fields", [])
                ],
            },
            indent=2,
        )

        return f"""
Explain these security findings in a form testing context:

Form Data:
{form_text}

Findings:
{findings_text}

{f'Additional Context: {context}' if context else ''}

Provide a JSON response with:
{{
    "explanations": {{"finding_category": "explanation"}},
    "remediation_suggestions": ["suggestion1", "suggestion2"],
    "risk_summary": "overall risk assessment"
}}

Respond ONLY with valid JSON, no markdown formatting.
"""

    def _build_persona_prompt(self, form_summary: dict) -> str:
        """Build prompt for persona recommendation."""
        return f"""
Recommend a testing persona for this form:

Form Type: {form_summary.get('form_type', 'unknown')}
Fields: {', '.join(form_summary.get('field_names', []))}
Field Classifications: {', '.join(form_summary.get('field_classifications', []))}

Available personas:
- attacker: Injects OWASP payloads (SQLi, XSS, command injection)
- copy_paster: Floods text fields with oversized/special-character input
- impatient_user: Rapid repeated submissions with minimal valid input

Provide a JSON response with:
{{
    "recommended_persona": "attacker|copy_paster|impatient_user",
    "confidence": 0.0-1.0,
    "reasoning": "why this persona is recommended",
    "alternative_personas": ["persona1", "persona2"]
}}

Respond ONLY with valid JSON, no markdown formatting.
"""

    def _get_system_prompt_analysis(self) -> str:
        """System prompt for form analysis."""
        return (
            "You are a web security expert analyzing HTML forms for vulnerabilities. "
            "Provide concise, technical security analysis. Focus on form purpose, "
            "field sensitivity, and potential attack vectors."
        )

    def _get_system_prompt_findings(self) -> str:
        """System prompt for findings explanation."""
        return (
            "You are a web security expert explaining security test findings. "
            "Provide clear, actionable explanations of vulnerabilities and remediation steps. "
            "Be specific about risks and impacts."
        )

    def _get_system_prompt_persona(self) -> str:
        """System prompt for persona recommendation."""
        return (
            "You are a web security testing expert recommending testing strategies. "
            "Match the form characteristics to the most appropriate testing persona. "
            "Consider form type, field sensitivity, and attack surface."
        )

    def _parse_ai_response(self, response: str) -> dict:
        """Parse AI response for form analysis."""
        try:
            # Extract JSON from response (handle markdown code blocks)
            json_str = response
            if "```json" in response:
                json_str = response.split("```json")[1].split("```")[0]
            elif "```" in response:
                json_str = response.split("```")[1].split("```")[0]

            return json.loads(json_str.strip())
        except (json.JSONDecodeError, IndexError) as e:
            logger.error(f"Failed to parse AI response: {e}")
            return {
                "form_purpose": "unknown",
                "form_purpose_confidence": 0.0,
                "risk_level": "unknown",
                "security_concerns": [],
                "field_insights": {},
                "recommended_persona": "impatient_user",
                "ai_reasoning": "Failed to parse AI response",
            }

    def _parse_findings_response(self, response: str) -> dict:
        """Parse AI response for findings explanation."""
        try:
            json_str = response
            if "```json" in response:
                json_str = response.split("```json")[1].split("```")[0]
            elif "```" in response:
                json_str = response.split("```")[1].split("```")[0]

            return json.loads(json_str.strip())
        except (json.JSONDecodeError, IndexError) as e:
            logger.error(f"Failed to parse findings response: {e}")
            return {"explanations": {}, "remediation_suggestions": [], "risk_summary": ""}

    def _parse_persona_response(self, response: str) -> dict:
        """Parse AI response for persona recommendation."""
        try:
            json_str = response
            if "```json" in response:
                json_str = response.split("```json")[1].split("```")[0]
            elif "```" in response:
                json_str = response.split("```")[1].split("```")[0]

            return json.loads(json_str.strip())
        except (json.JSONDecodeError, IndexError) as e:
            logger.error(f"Failed to parse persona response: {e}")
            return {
                "recommended_persona": "impatient_user",
                "confidence": 0.5,
                "reasoning": "Failed to parse AI response",
                "alternative_personas": [],
            }


# ─────────────────────────────────────────────────────────────────────────────
# Convenience function for easy integration
# ─────────────────────────────────────────────────────────────────────────────


def create_ai_analyzer(api_key: Optional[str] = None) -> AIFormAnalyzer:
    """
    Factory function to create an AI analyzer instance.

    Args:
        api_key: Optional API key. If None, loads from GOOGLE_API_KEY env var.

    Returns:
        AIFormAnalyzer instance.
    """
    return AIFormAnalyzer(api_key=api_key)
