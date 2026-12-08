"""Minimal Ollama client for BONEL.

Uses the local Ollama HTTP API.
"""

from __future__ import annotations

from typing import Any

import httpx

from backend.config import settings
from backend.utils.logger import setup_logger

logger = setup_logger()


class OllamaClient:
    """Small HTTP client for Ollama's /api/chat endpoint."""

    def __init__(
        self,
        base_url: str | None = None,
        model: str | None = None,
        timeout: int | None = None,
    ) -> None:
        self.base_url = (base_url or settings.ollama_base_url).rstrip("/")
        self.model = model or settings.ollama_model
        self.timeout = timeout or settings.ollama_timeout

    def chat(self, messages: list[dict[str, str]], *, model: str | None = None) -> str:
        """Send a chat request and return the assistant message content."""
        url = f"{self.base_url}/api/chat"
        payload: dict[str, Any] = {
            "model": model or self.model,
            "messages": messages,
            "stream": False,
        }
        logger.info("Calling Ollama model '%s' at %s", payload["model"], url)
        with httpx.Client(timeout=self.timeout) as client:
            resp = client.post(url, json=payload)
            resp.raise_for_status()
            data = resp.json()

        message = data.get("message", {})
        content = message.get("content")
        if not isinstance(content, str):
            raise RuntimeError("Unexpected Ollama response: missing message.content")
        return content.strip()

    def is_available(self) -> bool:
        """Check if Ollama server is reachable."""
        try:
            with httpx.Client(timeout=5) as client:
                resp = client.get(f"{self.base_url}/api/tags")
                return resp.status_code == 200
        except Exception:
            return False
