import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.main import app


def test_liveness_endpoint() -> None:
    response = TestClient(app).get("/health/live")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_readiness_endpoint_checks_database() -> None:
    with TestClient(app) as client:
        response = client.get("/health/ready")

    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_security_headers_are_present() -> None:
    with TestClient(app) as client:
        response = client.get("/")

    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


def test_request_id_is_echoed_or_generated() -> None:
    with TestClient(app) as client:
        echoed = client.get("/health/live", headers={"X-Request-ID": "trace-abc.1"})
        replaced = client.get("/health/live", headers={"X-Request-ID": "bad id\n"})

    assert echoed.headers["x-request-id"] == "trace-abc.1"
    assert replaced.headers["x-request-id"] != "bad id\n"
    assert len(replaced.headers["x-request-id"]) == 32


def test_retention_cron_requires_bearer_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "cron_secret", "c" * 32)
    with TestClient(app) as client:
        unauthorized = client.get("/internal/cron/retention")
        authorized = client.get(
            "/internal/cron/retention", headers={"Authorization": f"Bearer {'c' * 32}"}
        )

    assert unauthorized.status_code == 401
    assert authorized.status_code == 200
    assert authorized.json() == {"removed": 0}
