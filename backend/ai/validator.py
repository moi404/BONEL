"""Validation helpers for AI outputs.

Future use: detect hallucinated CVEs/versions and enforce structured responses.
"""

from __future__ import annotations


def validate_analysis_text(text: str) -> list[str]:
    """Return a list of warnings about the AI output (basic MVP checks)."""
    warnings: list[str] = []
    if not text or not text.strip():
        warnings.append("AI output is empty.")
    # Basic hallucination guard signal (not a blocker): mention of CVE without evidence source.
    if "CVE-" in text.upper():
        warnings.append("AI output mentions CVE IDs; verify they come from vulnerability engine evidence.")
    return warnings
