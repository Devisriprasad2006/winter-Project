from fastapi.testclient import TestClient

from backend.app.database.connection import normalize_database_url
from backend.app.main import app

client = TestClient(app)


def test_root_and_versioned_health() -> None:
    assert client.get("/health").status_code == 200
    assert client.get("/api/v1/health").status_code == 200


def test_openapi_available_in_development() -> None:
    assert client.get("/openapi.json").status_code == 200


def test_auth_required_for_scan() -> None:
    response = client.post(
        "/api/v1/scans",
        data={"language": "python", "code": "print('hello')"},
    )
    assert response.status_code == 401


def test_postgresql_urls_select_psycopg_driver() -> None:
    assert normalize_database_url("postgres://user:pass@db/app") == "postgresql+psycopg://user:pass@db/app"
    assert normalize_database_url("postgresql://user:pass@db/app") == "postgresql+psycopg://user:pass@db/app"
