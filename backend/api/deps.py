"""API security dependencies."""

from __future__ import annotations

import secrets

from fastapi import Header, HTTPException

from backend.config import settings


def require_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    """Reject requests without a valid API key.

    The API refuses to serve scan routes until ``BONEL_API_KEY`` is configured:
    failing closed is safer than exposing an unauthenticated scanner.
    """
    expected = settings.api_key
    if not expected:
        raise HTTPException(
            status_code=503,
            detail=(
                "API authentication is not configured. "
                "Set BONEL_API_KEY before exposing scan routes."
            ),
        )
    if not x_api_key or not secrets.compare_digest(x_api_key, expected):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )
