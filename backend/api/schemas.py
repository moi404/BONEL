"""Pydantic schemas for the BONEL HTTP API."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

ScanProfile = Literal["quick", "standard", "deep"]


class ScanRequest(BaseModel):
    target: str = Field(..., examples=["192.168.1.0/24"])
    profile: ScanProfile = "standard"
    ports: str | None = Field(None, examples=["22,80,443"])
    run_ai: bool = True
    generate_report: bool = True


class ScanListItem(BaseModel):
    id: int
    target: str
    profile: str
    created_at: datetime
    hosts_up: int
    open_services: int
    ai_status: str | None = None
    report_path: str | None = None
