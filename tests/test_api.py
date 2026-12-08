import pytest
from fastapi.testclient import TestClient

from backend.config import settings
from backend.main import app


@pytest.fixture
def api_headers(monkeypatch):
    monkeypatch.setattr(settings, "api_key", "test-secret")
    return {"X-API-Key": "test-secret"}


def test_health_endpoint_is_public(monkeypatch):
    monkeypatch.setattr(settings, "api_key", None)
    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_scan_routes_require_api_key(api_headers):
    with TestClient(app) as client:
        unauthorized = client.get("/scans")
        authorized = client.get("/scans", headers=api_headers)

    assert unauthorized.status_code == 401
    assert authorized.status_code == 200
    assert isinstance(authorized.json(), list)


def test_scan_routes_disabled_when_key_not_configured(monkeypatch):
    monkeypatch.setattr(settings, "api_key", None)
    with TestClient(app) as client:
        response = client.get("/scans")

    assert response.status_code == 503
    assert "BONEL_API_KEY" in response.json()["detail"]


def test_wrong_api_key_is_rejected(api_headers):
    with TestClient(app) as client:
        response = client.get("/scans", headers={"X-API-Key": "wrong"})

    assert response.status_code == 401


def test_create_scan_rejects_invalid_target(api_headers):
    with TestClient(app) as client:
        response = client.post(
            "/scans",
            headers=api_headers,
            json={"target": "not a valid target!!", "run_ai": False, "generate_report": False},
        )

    assert response.status_code == 400
    assert "Invalid target" in response.json()["detail"]
