"""Application configuration for BONEL."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

# Project root: backend/config.py -> backend/ -> BONEL/
PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Central BONEL settings loaded from environment variables / .env.

    Environment variables use the ``BONEL_`` prefix (e.g. ``BONEL_SCAN_TIMEOUT``),
    matching the names documented in ``.env.example``.
    """

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        env_prefix="BONEL_",
        extra="ignore",
    )

    app_name: str = "BONEL"
    env: str = "development"
    debug: bool = True

    # Scan
    default_target: str = "127.0.0.1"
    scan_timeout: int = 300
    connect_timeout: float = 0.8
    banner_timeout: float = 1.5
    max_concurrency: int = 300
    host_concurrency: int = 4
    service_detection: bool = True
    discovery_timeout: float = 0.6
    discovery_concurrency: int = 128

    # Database (SQLite for the MVP; PostgreSQL remains supported)
    database_url: str = "sqlite:///./data/bonel.db"

    # Ollama / AI
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen3:8b"
    ollama_timeout: int = 120

    # Paths
    reports_dir: str = "./data/reports"
    scans_dir: str = "./data/scans"

    # API
    api_host: str = "0.0.0.0"
    api_port: int = 8000

    # Security
    api_key: str | None = None
    min_scan_interval: float = 2.0

    @property
    def throttle_path(self) -> Path:
        return self.resolve_path("./data/.scan_throttle")

    @property
    def base_dir(self) -> Path:
        """Project root directory (the folder containing ``bonel.py``)."""
        return PROJECT_ROOT

    def resolve_path(self, value: str) -> Path:
        """Resolve a configured path relative to the project root.

        Relative paths in ``.env`` are intentionally anchored to the project
        root, not to the current working directory, so BONEL behaves the same
        whatever folder it is launched from.
        """
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = self.base_dir / path
        return path

    @property
    def reports_path(self) -> Path:
        path = self.resolve_path(self.reports_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def scans_path(self) -> Path:
        path = self.resolve_path(self.scans_dir)
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def sqlalchemy_url(self) -> str:
        """Database URL with relative SQLite paths anchored to the project root."""
        prefix = "sqlite:///"
        if not self.database_url.startswith(prefix):
            return self.database_url

        raw = self.database_url[len(prefix):]
        if raw == ":memory:":
            return self.database_url

        path = Path(raw).expanduser()
        if not path.is_absolute():
            path = self.resolve_path(raw)
        return f"sqlite:///{path}"


settings = Settings()
