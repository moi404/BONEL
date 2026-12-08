from backend.config import PROJECT_ROOT, Settings


def test_relative_paths_are_resolved_from_project_root():
    config = Settings(_env_file=None)

    resolved = config.resolve_path("./data/reports")

    assert resolved == PROJECT_ROOT / "data" / "reports"
    # Regression guard: paths must not resolve under backend/.
    assert "backend" not in resolved.parts


def test_env_values_use_bonel_prefix(monkeypatch):
    monkeypatch.setenv("BONEL_SCAN_TIMEOUT", "42")

    config = Settings(_env_file=None)

    assert config.scan_timeout == 42


def test_unprefixed_env_values_are_ignored(monkeypatch):
    monkeypatch.delenv("BONEL_SCAN_TIMEOUT", raising=False)
    monkeypatch.setenv("SCAN_TIMEOUT", "99")

    config = Settings(_env_file=None)

    assert config.scan_timeout == 300


def test_security_defaults(monkeypatch):
    monkeypatch.delenv("BONEL_API_KEY", raising=False)
    monkeypatch.delenv("BONEL_MIN_SCAN_INTERVAL", raising=False)

    config = Settings(_env_file=None)

    assert config.api_key is None
    assert config.min_scan_interval == 2.0


def test_native_engine_defaults(monkeypatch):
    for name in (
        "BONEL_CONNECT_TIMEOUT",
        "BONEL_BANNER_TIMEOUT",
        "BONEL_MAX_CONCURRENCY",
        "BONEL_SERVICE_DETECTION",
    ):
        monkeypatch.delenv(name, raising=False)

    config = Settings(_env_file=None)

    assert config.connect_timeout == 0.8
    assert config.banner_timeout == 1.5
    assert config.max_concurrency == 300
    assert config.service_detection is True
    assert not hasattr(config, "nmap_path")
