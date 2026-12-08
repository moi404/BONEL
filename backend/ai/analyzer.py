"""AI analysis orchestration for BONEL."""

from __future__ import annotations

from backend.ai.ollama_client import OllamaClient
from backend.ai.prompts import SYSTEM_PROMPT, build_user_prompt
from backend.config import settings
from backend.models import AiAnalysis, ScanResult
from backend.utils.logger import setup_logger

logger = setup_logger()


def analyze_scan(scan_result: ScanResult) -> AiAnalysis:
    """Analyze a normalized scan result using Ollama.

    Returns a structured dict containing the model output. On failure, the caller
    should catch exceptions and attach the error to the scan result.
    """
    client = OllamaClient()

    if not client.is_available():
        raise RuntimeError(
            f"Ollama is not reachable at {settings.ollama_base_url}. "
            "Start Ollama or run with --no-ai."
        )

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": build_user_prompt(scan_result)},
    ]
    content = client.chat(messages)

    return AiAnalysis(
        status="ok",
        provider="ollama",
        model=settings.ollama_model,
        summary_markdown=content,
    )
