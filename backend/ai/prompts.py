"""Prompt templates for BONEL AI analysis."""

from __future__ import annotations

from backend.models import ScanResult

SYSTEM_PROMPT = """You are BONEL AI, a network security analysis assistant.

Your job is to analyze structured network scan results and produce a clear, cautious,
and actionable security assessment.

Rules:
- Use ONLY the data provided in the scan results. Do not invent hosts, ports, services, CVEs, or versions.
- Distinguish clearly between: observed facts, hypotheses, and recommendations.
- A detected version or exposed service is NOT automatically a confirmed vulnerability.
- If evidence is missing, say "requires verification".
- Be practical and concise.
- Prioritize the most exposed/risky observations.
- Output in Markdown with the following sections:
  1. Executive Summary
  2. Observed Facts
  3. Potential Risks (requires verification where appropriate)
  4. Recommended Actions
  5. Limitations
"""


def build_user_prompt(scan_result: ScanResult) -> str:
    """Build the user prompt from a typed BONEL scan result."""
    # Keep the prompt focused: include key fields, not raw probe data.
    import json

    compact = scan_result.model_dump(include={"target", "profile", "summary", "hosts"})
    data = json.dumps(compact, ensure_ascii=False, indent=2)
    return (
        "Analyze the following BONEL network scan results. "
        "Provide a security assessment following the required sections.\n\n"
        f"SCAN_RESULTS_JSON:\n```json\n{data}\n```"
    )
