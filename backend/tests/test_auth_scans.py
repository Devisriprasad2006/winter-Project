from fastapi.testclient import TestClient

from backend.app.database.connection import Base, engine
from backend.app.main import app

client = TestClient(app)


def setup_module() -> None:
    Base.metadata.create_all(bind=engine)


def test_register_login_and_current_user() -> None:
    email = "phase2-test@example.com"
    registration = client.post(
        "/api/v1/auth/register",
        json={"name": "Test User", "email": email, "password": "A-secure-password-123"},
    )
    assert registration.status_code in (201, 409)

    login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "A-secure-password-123"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200


def test_register_duplicate_email() -> None:
    payload = {"name": "Duplicate", "email": "duplicate-final@example.com", "password": "A-secure-password-123"}
    first = client.post("/api/v1/auth/register", json=payload)
    second = client.post("/api/v1/auth/register", json=payload)
    assert first.status_code == 201
    assert second.status_code == 409


def test_direct_python_scan_and_status() -> None:
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "phase2-test@example.com", "password": "A-secure-password-123"},
    )
    if login.status_code != 200:
        registration = client.post(
            "/api/v1/auth/register",
            json={"name": "Test User", "email": "phase2-test@example.com", "password": "A-secure-password-123"},
        )
        assert registration.status_code in (201, 409)
        login = client.post(
            "/api/v1/auth/login",
            json={"email": "phase2-test@example.com", "password": "A-secure-password-123"},
        )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    response = client.post(
        "/api/v1/scans",
        headers=headers,
        data={"language": "python", "code": "import os\nos.system('echo ' + input())\npassword='hardcoded-secret-value'\n"},
    )
    assert response.status_code == 202
    scan_id = response.json()["id"]
    status_response = client.get(f"/api/v1/scans/{scan_id}/status", headers=headers)
    assert status_response.status_code == 200
    assert status_response.json()["status"] in {"pending", "processing", "completed", "partially_completed", "failed"}
