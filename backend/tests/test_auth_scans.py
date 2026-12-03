from fastapi.testclient import TestClient

from backend.app.database.connection import Base, engine, SessionLocal
from backend.app.database.models import User
from sqlalchemy import delete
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
    with SessionLocal() as db:
        db.execute(delete(User).where(User.email == payload["email"]))
        db.commit()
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
    assert status_response.json()["ai_status"] in {"processing", "unavailable", "completed", "failed"}


def test_multiple_file_upload_scan() -> None:
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "phase2-test@example.com", "password": "A-secure-password-123"},
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"} if login.status_code == 200 else {}
    if not headers:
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
        data={"language": "python", "code": ""},
        files=[
            ("files", ("first.py", b"password='secret-value'\n", "text/x-python")),
            ("files", ("second.py", b"import os\nos.system('echo ' + input())\n", "text/x-python")),
        ],
    )
    assert response.status_code == 202
    assert "2 source files" == response.json()["filename"]


def test_findings_list_is_user_scoped_and_status_update_works() -> None:
    owner_email = "finding-owner@example.com"
    owner_payload = {"name": "Owner", "email": owner_email, "password": "A-secure-password-123"}
    owner_registration = client.post("/api/v1/auth/register", json=owner_payload)
    assert owner_registration.status_code in (201, 409)
    owner_login = client.post("/api/v1/auth/login", json={"email": owner_email, "password": owner_payload["password"]})
    owner_headers = {"Authorization": f"Bearer {owner_login.json()['access_token']}"}

    scan = client.post(
        "/api/v1/scans",
        headers=owner_headers,
        data={"language": "python", "code": "password='hardcoded-secret-value'\n"},
    )
    assert scan.status_code == 202
    scan_id = scan.json()["id"]

    import time
    for _ in range(20):
        status_response = client.get(f"/api/v1/scans/{scan_id}/status", headers=owner_headers)
        if status_response.json()["status"] not in {"pending", "processing"}:
            break
        time.sleep(0.25)

    findings = client.get("/api/v1/vulnerabilities", headers=owner_headers)
    assert findings.status_code == 200
    if findings.json():
        finding_id = findings.json()[0]["id"]
        update = client.patch(
            f"/api/v1/vulnerabilities/{finding_id}",
            headers=owner_headers,
            json={"status": "fixed"},
        )
        assert update.status_code == 200
        assert update.json()["status"] == "fixed"

    other_email = "finding-other@example.com"
    other_payload = {"name": "Other", "email": other_email, "password": "A-secure-password-123"}
    other_registration = client.post("/api/v1/auth/register", json=other_payload)
    assert other_registration.status_code in (201, 409)
    other_login = client.post("/api/v1/auth/login", json={"email": other_email, "password": other_payload["password"]})
    other_headers = {"Authorization": f"Bearer {other_login.json()['access_token']}"}
    assert client.get(f"/api/v1/scans/{scan_id}", headers=other_headers).status_code == 404
