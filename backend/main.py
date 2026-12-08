"""FastAPI application for BONEL.

Run with:
    uvicorn backend.main:app --reload
"""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from backend.api.scans import router as scans_router
from backend.config import settings
from backend.database.connection import init_db


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="BONEL API",
    version="0.1.0-mvp",
    description="AI-Powered Network Security Intelligence Platform (MVP API)",
    lifespan=lifespan,
)

app.include_router(scans_router)


@app.get("/health", tags=["system"])
def health() -> dict:
    return {"status": "ok", "service": settings.app_name, "version": "0.1.0-mvp"}
