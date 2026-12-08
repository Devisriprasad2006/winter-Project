from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from jose import jwt
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from backend.app.api import scan_routes
from backend.app.core.limits import limiter
from backend.app.database.connection import Base, get_db
from backend.app.database.models import Scan
from backend.app.core.config import get_settings
from backend.app.main import app


@pytest.fixture
def client(tmp_path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("JWT_SECRET_KEY", "isolated-test-key-with-at-least-thirty-two-characters")
    monkeypatch.setenv("LLM_PROVIDER", "none")
    test_engine = create_engine(
        f"sqlite:///{(tmp_path / 'test.sqlite').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=test_engine)
    test_session_factory = sessionmaker(bind=test_engine, autoflush=False, expire_on_commit=False)

    def override_get_db():
        with test_session_factory() as db:
            yield db

    app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr(scan_routes, "get_session_factory", lambda: test_session_factory)
    app.state.test_session_factory = test_session_factory
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    del app.state.test_session_factory
    test_engine.dispose()


def _authenticated_headers(client: TestClient, email: str) -> dict[str, str]:
    password = "A-secure-password-123"
    registration = client.post(
        "/api/v1/auth/register",
        json={"name": "Workflow User", "email": email, "password": password},
    )
    assert registration.status_code == 201
    login = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_register_login_and_current_user(client: TestClient) -> None:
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


def test_register_duplicate_email(client: TestClient) -> None:
    payload = {"name": "Duplicate", "email": "duplicate-final@example.com", "password": "A-secure-password-123"}
    first = client.post("/api/v1/auth/register", json=payload)
    second = client.post("/api/v1/auth/register", json=payload)
    assert first.status_code == 201
    assert second.status_code == 409


def test_invalid_and_expired_tokens_are_rejected(client: TestClient) -> None:
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.post(
        "/api/v1/auth/login",
        json={"email": "nobody@example.com", "password": "wrong-password"},
    ).status_code == 401
    settings = get_settings()
    expired = jwt.encode(
        {"sub": "deleted-user", "exp": datetime.now(timezone.utc) - timedelta(minutes=1)},
        settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )
    assert client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {expired}"},
    ).status_code == 401


def test_profile_name_update_persists(client: TestClient) -> None:
    email = "profile-update@example.com"
    payload = {"name": "Initial Name", "email": email, "password": "A-secure-password-123"}
    registration = client.post("/api/v1/auth/register", json=payload)
    assert registration.status_code in (201, 409)
    login = client.post("/api/v1/auth/login", json={"email": email, "password": payload["password"]})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    updated = client.patch("/api/v1/auth/me", headers=headers, json={"name": "Updated Name"})
    assert updated.status_code == 200
    assert updated.json()["name"] == "Updated Name"
    assert client.patch("/api/v1/auth/me", headers=headers, json={"name": "   "}).status_code == 422
    assert client.get("/api/v1/auth/me", headers=headers).json()["name"] == "Updated Name"


def test_direct_python_scan_and_status(client: TestClient) -> None:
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
    history = client.get("/api/v1/history", headers=headers)
    assert history.status_code == 200
    assert any(item["id"] == scan_id for item in history.json())
    dashboard = client.get("/api/v1/dashboard", headers=headers)
    assert dashboard.status_code == 200
    assert dashboard.json()["total_scans"] >= 1
    with client.app.state.test_session_factory() as db:
        persisted = db.scalar(select(Scan).where(Scan.id == scan_id))
        assert persisted is not None
        assert persisted.user_id
        assert persisted.risk_score >= 0


def test_dashboard_analytics_and_recent_activity_are_user_scoped(client: TestClient) -> None:
    owner_headers = _authenticated_headers(client, "dashboard-owner@example.com")
    scan = client.post(
        "/api/v1/scans",
        headers=owner_headers,
        data={
            "language": "python",
            "filename": "metrics.py",
            "code": "password = 'dashboard-secret-value'\ncursor.execute('SELECT ' + user_input)\n",
        },
    )
    assert scan.status_code == 202
    results = client.get(f"/api/v1/scans/{scan.json()['id']}/results", headers=owner_headers)
    assert results.status_code == 200
    findings = results.json()["findings"]
    assert findings

    dashboard = client.get("/api/v1/dashboard", headers=owner_headers)
    assert dashboard.status_code == 200
    data = dashboard.json()
    assert data["total_scans"] == 1
    assert data["total_vulnerabilities"] == len(findings)
    assert sum(data["severity_counts"].values()) == len(findings)
    assert data["language_distribution"] == {"python": 1}
    assert data["recent_scans"][0]["id"] == scan.json()["id"]
    assert sum(item["scans"] for item in data["scan_activity"]) == 1
    assert len(data["risk_score_trends"]) == 1

    other_headers = _authenticated_headers(client, "dashboard-other@example.com")
    other_dashboard = client.get("/api/v1/dashboard", headers=other_headers)
    assert other_dashboard.status_code == 200
    assert other_dashboard.json()["total_scans"] == 0
    assert other_dashboard.json()["total_vulnerabilities"] == 0
    assert other_dashboard.json()["recent_scans"] == []


def test_multiple_file_upload_scan(client: TestClient) -> None:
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
    results = client.get(f"/api/v1/scans/{response.json()['id']}/results", headers=headers)
    assert results.status_code == 200
    findings = results.json()["findings"]
    assert {finding["file_name"] for finding in findings} == {"first.py", "second.py"}


def test_java_source_scan_persists_findings_and_risk_score(client: TestClient) -> None:
    headers = _authenticated_headers(client, "java-owner@example.com")
    response = client.post(
        "/api/v1/scans",
        headers=headers,
        data={
            "language": "java",
            "filename": r"..\src\Controller.java",
            "code": 'class Controller { String password = "hardcoded"; }\n',
        },
    )
    assert response.status_code == 202
    assert response.json()["filename"] == "Controller.java"
    results = client.get(f"/api/v1/scans/{response.json()['id']}/results", headers=headers)
    assert results.status_code == 200
    scan_record = results.json()["scan"]
    findings = results.json()["findings"]
    assert scan_record["risk_score"] > 0
    assert any(
        item["file_name"] == "Controller.java"
        and item["line_number"] == 1
        and item["vulnerability_type"] == "Hardcoded Credentials"
        for item in findings
    )


def test_upload_filename_is_sanitized_and_source_is_not_executed(client: TestClient, tmp_path) -> None:
    headers = _authenticated_headers(client, "filename-owner@example.com")
    marker = tmp_path / "source-executed.marker"
    source = f"from pathlib import Path\npassword = 'test-secret-value'\nPath({str(marker)!r}).write_text('executed')\n"
    scan = client.post(
        "/api/v1/scans",
        headers=headers,
        data={"language": "python", "code": source, "filename": r"..\..\unsafe.py"},
    )
    assert scan.status_code == 202
    assert scan.json()["filename"] == "unsafe.py"
    results = client.get(f"/api/v1/scans/{scan.json()['id']}/results", headers=headers)
    assert results.status_code == 200
    assert results.json()["findings"]
    assert all(item["file_name"] == "unsafe.py" for item in results.json()["findings"])
    assert not marker.exists()


def test_scan_rejects_oversize_content_and_too_many_files(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    headers = _authenticated_headers(client, "limits-owner@example.com")
    monkeypatch.setenv("MAX_UPLOAD_SIZE", "1024")
    too_large = client.post(
        "/api/v1/scans",
        headers=headers,
        data={"language": "python", "code": "x" * 1025},
    )
    assert too_large.status_code == 413

    combined_too_large = client.post(
        "/api/v1/scans",
        headers=headers,
        data={"language": "python", "code": ""},
        files=[
            ("files", ("first.py", b"x" * 600, "text/x-python")),
            ("files", ("second.py", b"y" * 600, "text/x-python")),
        ],
    )
    assert combined_too_large.status_code == 413

    files = [("files", (f"file-{index}.py", b"x", "text/x-python")) for index in range(21)]
    too_many = client.post(
        "/api/v1/scans",
        headers=headers,
        data={"language": "python", "code": ""},
        files=files,
    )
    assert too_many.status_code == 413


def test_scan_rejects_unsupported_extensions_empty_and_non_utf8_files(client: TestClient) -> None:
    headers = _authenticated_headers(client, "file-validation@example.com")
    unsupported = client.post(
        "/api/v1/scans",
        headers=headers,
        data={"language": "python", "code": ""},
        files=[("files", ("source.txt", b"print('hello')", "text/plain"))],
    )
    empty = client.post(
        "/api/v1/scans",
        headers=headers,
        data={"language": "python", "code": ""},
        files=[("files", ("empty.py", b"", "text/x-python"))],
    )
    non_utf8 = client.post(
        "/api/v1/scans",
        headers=headers,
        data={"language": "python", "code": ""},
        files=[("files", ("invalid.py", b"\xff\xfe", "text/x-python"))],
    )
    assert unsupported.status_code == 400
    assert empty.status_code == 400
    assert non_utf8.status_code == 400


def test_login_rate_limit_returns_too_many_requests(client: TestClient) -> None:
    was_enabled = limiter.enabled
    limiter.enabled = True
    try:
        responses = [
            client.post(
                "/api/v1/auth/login",
                json={"email": "rate-limit@example.com", "password": "not-a-valid-account"},
            )
            for _ in range(11)
        ]
    finally:
        limiter.enabled = was_enabled
    assert [response.status_code for response in responses[:10]] == [401] * 10
    assert responses[10].status_code == 429


def test_registration_rate_limit_returns_too_many_requests(client: TestClient) -> None:
    was_enabled = limiter.enabled
    limiter.enabled = True
    try:
        responses = [
            client.post(
                "/api/v1/auth/register",
                json={
                    "name": "Rate Limited User",
                    "email": f"register-limit-{index}@example.com",
                    "password": "A-secure-password-123",
                },
            )
            for index in range(6)
        ]
    finally:
        limiter.enabled = was_enabled
    assert [response.status_code for response in responses[:5]] == [201] * 5
    assert responses[5].status_code == 429


def test_scan_rate_limit_returns_too_many_requests(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    headers = _authenticated_headers(client, "scan-rate-limit@example.com")
    monkeypatch.setattr(scan_routes, "process_scan", lambda *args: None)
    was_enabled = limiter.enabled
    limiter.enabled = True
    try:
        responses = [
            client.post(
                "/api/v1/scans",
                headers=headers,
                data={"language": "python", "code": "password = 'rate-limit-secret'\n"},
            )
            for _ in range(11)
        ]
    finally:
        limiter.enabled = was_enabled
    assert [response.status_code for response in responses[:10]] == [202] * 10
    assert responses[10].status_code == 429


def test_findings_list_is_user_scoped_and_status_update_works(client: TestClient) -> None:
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
    owned_finding = findings.json()[0]
    assert client.get(
        f"/api/v1/vulnerabilities/{owned_finding['id']}",
        headers=other_headers,
    ).status_code == 404
    assert client.patch(
        f"/api/v1/vulnerabilities/{owned_finding['id']}",
        headers=other_headers,
        json={"status": "fixed"},
    ).status_code == 404


def test_pdf_report_contains_valid_pdf_bytes_and_is_owner_scoped(client: TestClient) -> None:
    email = "report-owner@example.com"
    password = "A-secure-password-123"
    registration = client.post(
        "/api/v1/auth/register",
        json={"name": "Report Owner", "email": email, "password": password},
    )
    assert registration.status_code in (201, 409)
    login = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    owner_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    scan = client.post(
        "/api/v1/scans",
        headers=owner_headers,
        data={"language": "python", "code": 'password = "report-test-secret"\n'},
    )
    assert scan.status_code == 202
    scan_id = scan.json()["id"]

    preview = client.get(f"/api/v1/reports/{scan_id}", headers=owner_headers)
    assert preview.status_code == 200
    assert preview.json()["total_findings"] >= 1
    assert preview.json()["findings"][0]["scanner_source"]

    pdf_response = client.get(f"/api/v1/reports/{scan_id}/download", headers=owner_headers)
    assert pdf_response.status_code == 200
    assert pdf_response.headers["content-type"] == "application/pdf"
    assert pdf_response.headers["content-disposition"].endswith(f'"security-report-{scan_id}.pdf"')
    assert pdf_response.content.startswith(b"%PDF-")
    assert b"%%EOF" in pdf_response.content

    other_email = "report-other@example.com"
    other_registration = client.post(
        "/api/v1/auth/register",
        json={"name": "Other", "email": other_email, "password": password},
    )
    assert other_registration.status_code in (201, 409)
    other_login = client.post("/api/v1/auth/login", json={"email": other_email, "password": password})
    other_headers = {"Authorization": f"Bearer {other_login.json()['access_token']}"}
    assert client.get(f"/api/v1/reports/{scan_id}/download", headers=other_headers).status_code == 404


def test_ai_disabled_status_and_fallback_keep_static_scanning_available(client: TestClient) -> None:
    headers = _authenticated_headers(client, "ai-disabled@example.com")
    status_response = client.get("/api/v1/ai/status", headers=headers)
    assert status_response.status_code == 200
    assert status_response.json()["status"] == "disabled"
    assert status_response.json()["configured"] is False

    scan = client.post(
        "/api/v1/scans",
        headers=headers,
        data={"language": "python", "code": "password = 'test-secret-value'\n"},
    )
    assert scan.status_code == 202
    results = client.get(f"/api/v1/scans/{scan.json()['id']}/results", headers=headers)
    finding = results.json()["findings"][0]
    assert finding["recommendation"]["ai_generated"] is False
    assert finding["recommendation"]["secure_recommendation"]
    assert "secret manager" in finding["recommendation"]["secure_recommendation"].lower()
    explanation = client.post(
        f"/api/v1/ai/findings/{finding['id']}/explain",
        headers=headers,
    )
    assert explanation.status_code == 503


def test_gemini_scan_enriches_findings_detects_candidates_and_persists_explanations(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json
    from unittest.mock import patch

    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaTestKeyForIntegrationSuite12345")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")

    headers = _authenticated_headers(client, "gemini-user@example.com")
    status_response = client.get("/api/v1/ai/status", headers=headers)
    assert status_response.status_code == 200
    assert status_response.json()["provider"] == "gemini"
    assert status_response.json()["configured"] is True
    assert status_response.json()["status"] == "configured"

    def fake_gemini_generate(self, messages, response_format="text"):
        user_msg = messages[-1]["content"]
        if "Explain ONLY the supplied static scanner finding" in user_msg:
            return json.dumps({
                "summary": "Hardcoded password literal detected in source.",
                "vulnerability_type": "Hardcoded Credentials",
                "cwe_id": "CWE-798",
                "severity": "Medium",
                "root_cause": "Password is assigned directly as a string literal.",
                "impact": "Anyone reading the repository can recover the secret.",
                "recommendation": "Load credentials from environment variables or a secret manager.",
                "secure_code": "password = os.environ['APP_PASSWORD']",
                "changes_explained": ["Read secret from environment variable."],
                "confidence": "High",
                "references": ["CWE-798"],
            })
        if "Analyze the supplied" in user_msg:
            return json.dumps({
                "summary": "Identified potential SSRF in outbound HTTP call.",
                "candidates": [
                    {
                        "vulnerability_type": "Server-Side Request Forgery",
                        "cwe_id": "CWE-918",
                        "rule_id": "LLM-SSRF-001",
                        "severity": "High",
                        "line_number": 3,
                        "code_snippet": "requests.get(target_url)",
                        "description": "Unvalidated target_url passed to requests.get.",
                        "recommendation": "Restrict destination hostnames to an explicit allowlist.",
                        "secure_code": "safe_fetch(target_url)",
                        "confidence": "High",
                    }
                ],
            })
        return json.dumps({
            "summary": "Scan detected hardcoded credentials and a candidate SSRF.",
            "critical_summary": "No critical findings were reported.",
            "high_risk_summary": "One candidate High-severity SSRF requires allowlist validation.",
            "common_patterns": ["Missing input validation"],
            "remediation_priorities": ["Validate outbound URLs", "Externalize secrets"],
        })

    monkeypatch.setattr(scan_routes, "scan_source", lambda src, lang, fname, timeout=120: {
        "findings": [{
            "rule_id": "B105",
            "vulnerability_type": "Hardcoded Credentials",
            "severity": "Medium",
            "file_name": fname,
            "line_number": 1,
            "code_snippet": "password = 'hardcoded-value'",
            "description": "A credential appears to be assigned a literal value.",
            "scanner_source": "custom",
            "status": "potential",
        }],
        "warnings": [],
        "status": "completed",
    })

    with patch(
        "backend.app.services.ai.gemini_provider.GeminiProvider.generate",
        new=fake_gemini_generate,
    ):
        scan = client.post(
            "/api/v1/scans",
            headers=headers,
            data={
                "language": "python",
                "filename": "app.py",
                "code": (
                    "password = 'hardcoded-value'\n"
                    "def fetch(target_url):\n"
                    "    return requests.get(target_url)\n"
                ),
            },
        )
        assert scan.status_code == 202
        scan_id = scan.json()["id"]

        results = client.get(f"/api/v1/scans/{scan_id}/results", headers=headers)
        assert results.status_code == 200
        body = results.json()
        assert body["scan"]["ai_status"] == "completed"
        findings = body["findings"]
        assert len(findings) == 2
        sources = {item["scanner_source"] for item in findings}
        assert sources == {"custom", "llm"}
        assert all(item["recommendation"]["ai_generated"] is True for item in findings)
        ssrf = next(item for item in findings if item["scanner_source"] == "llm")
        assert ssrf["vulnerability_type"] == "Server-Side Request Forgery"
        assert ssrf["status"] == "potential"
        assert ssrf["recommendation"]["corrected_code"] == "safe_fetch(target_url)"
        assert ssrf["recommendation"]["analysis_details"]["root_cause"]
        assert ssrf["recommendation"]["analysis_details"]["attack_scenario"]
        assert ssrf["recommendation"]["analysis_details"]["steps_to_fix"]

        custom_finding = next(item for item in findings if item["scanner_source"] == "custom")
        explain_resp = client.post(
            f"/api/v1/ai/findings/{custom_finding['id']}/explain",
            headers=headers,
        )
        assert explain_resp.status_code == 200
        assert explain_resp.json()["secure_code"] == "password = os.environ['APP_PASSWORD']"

        analyze_resp = client.post(
            "/api/v1/ai/analyze",
            headers=headers,
            json={"language": "python", "source": "requests.get(user_url)\n"},
        )
        assert analyze_resp.status_code == 200
        assert analyze_resp.json()["candidates"][0]["vulnerability_type"] == "Server-Side Request Forgery"

        summary_resp = client.post(f"/api/v1/ai/scans/{scan_id}/summary", headers=headers)
        assert summary_resp.status_code == 200
        assert "SSRF" in summary_resp.json()["summary"]


def test_disabled_provider_ignores_present_gemini_key(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_PROVIDER", "none")
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaIgnoredBecauseDisabled12345")
    headers = _authenticated_headers(client, "disabled-with-key@example.com")
    status_response = client.get("/api/v1/ai/status", headers=headers)
    assert status_response.status_code == 200
    assert status_response.json()["status"] == "disabled"
    analyze_resp = client.post(
        "/api/v1/ai/analyze",
        headers=headers,
        json={"language": "python", "source": "print('hi')\n"},
    )
    assert analyze_resp.status_code == 503


def test_password_reset_change_password_and_account_deletion_isolation(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from backend.app.api import auth_routes

    sent_tokens: list[tuple[str, str]] = []
    monkeypatch.setattr(
        auth_routes,
        "send_password_reset_email",
        lambda email, token: sent_tokens.append((email, token)) or True,
    )

    user_a_headers = _authenticated_headers(client, "user-a-reset@example.com")
    user_b_headers = _authenticated_headers(client, "user-b-keep@example.com")

    # Unknown email still returns generic 200 without dispatching token
    unknown_resp = client.post(
        "/api/v1/auth/password-reset/request",
        json={"email": "does-not-exist@example.com"},
    )
    assert unknown_resp.status_code == 200
    assert sent_tokens == []

    # Valid email dispatches token; confirm updates password and invalidates reuse
    reset_req = client.post(
        "/api/v1/auth/password-reset/request",
        json={"email": "user-a-reset@example.com"},
    )
    assert reset_req.status_code == 200
    assert len(sent_tokens) == 1
    token = sent_tokens[0][1]

    confirm = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": token, "new_password": "Brand-New-Password-123!"},
    )
    assert confirm.status_code == 200

    # Token cannot be reused
    reuse = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": token, "new_password": "Another-Password-123!"},
    )
    assert reuse.status_code == 400

    # Old password fails, new password succeeds
    assert client.post(
        "/api/v1/auth/login",
        json={"email": "user-a-reset@example.com", "password": "A-secure-password-123"},
    ).status_code == 401
    login_new = client.post(
        "/api/v1/auth/login",
        json={"email": "user-a-reset@example.com", "password": "Brand-New-Password-123!"},
    )
    assert login_new.status_code == 200
    user_a_headers = {"Authorization": f"Bearer {login_new.json()['access_token']}"}

    # Authenticated change password
    assert client.post(
        "/api/v1/auth/change-password",
        headers=user_a_headers,
        json={"current_password": "Brand-New-Password-123!", "new_password": "Third-Password-123!"},
    ).status_code == 200

    # Create scans for both accounts and verify multi-user isolation & deletion safety
    scan_a = client.post(
        "/api/v1/scans",
        headers=user_a_headers,
        data={"language": "python", "code": "password = 'user-a-secret'\n"},
    )
    scan_b = client.post(
        "/api/v1/scans",
        headers=user_b_headers,
        data={"language": "python", "code": "password = 'user-b-secret'\n"},
    )
    assert scan_a.status_code == 202
    assert scan_b.status_code == 202

    # Wrong password for deletion is rejected
    assert client.request(
        "DELETE",
        "/api/v1/auth/me",
        headers=user_a_headers,
        json={"password": "wrong-password"},
    ).status_code == 401

    # Valid password deletes user A, invalidates JWT, and preserves user B's data
    assert client.request(
        "DELETE",
        "/api/v1/auth/me",
        headers=user_a_headers,
        json={"password": "Third-Password-123!"},
    ).status_code == 204
    assert client.get("/api/v1/auth/me", headers=user_a_headers).status_code == 401
    assert len(client.get("/api/v1/history", headers=user_b_headers).json()) == 1


def test_dependency_manifest_upload_and_github_repository_scan(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    headers = _authenticated_headers(client, "phase2-advanced@example.com")

    # Upload requirements.txt manifest
    dep_scan = client.post(
        "/api/v1/scans",
        headers=headers,
        data={"language": "python", "code": ""},
        files=[("files", ("requirements.txt", b"flask==2.2.0\n", "text/plain"))],
    )
    assert dep_scan.status_code == 202
    dep_results = client.get(f"/api/v1/scans/{dep_scan.json()['id']}/results", headers=headers)
    assert dep_results.status_code == 200
    assert any(
        item["scanner_source"] == "dependency" and item["rule_id"] == "CVE-2023-30861"
        for item in dep_results.json()["findings"]
    )

    # GitHub scan requires authorization_confirmed=true and valid https://github.com/ URL
    assert client.post(
        "/api/v1/scans/github",
        headers=headers,
        json={
            "repo_url": "https://github.com/example/repo",
            "branch": "main",
            "language": "python",
            "authorization_confirmed": False,
        },
    ).status_code == 400

    assert client.post(
        "/api/v1/scans/github",
        headers=headers,
        json={
            "repo_url": "http://169.254.169.254/latest/meta-data",
            "branch": "main",
            "language": "python",
            "authorization_confirmed": True,
        },
    ).status_code == 400

    monkeypatch.setattr(
        scan_routes,
        "fetch_github_repository_sources",
        lambda **kwargs: [{"filename": "app.py", "source": "password = 'repo-secret-value'\n"}],
    )
    gh_scan = client.post(
        "/api/v1/scans/github",
        headers=headers,
        json={
            "repo_url": "https://github.com/example/repo",
            "branch": "main",
            "language": "python",
            "authorization_confirmed": True,
        },
    )
    assert gh_scan.status_code == 202
    assert gh_scan.json()["filename"] == "example/repo@main"
    gh_results = client.get(f"/api/v1/scans/{gh_scan.json()['id']}/results", headers=headers)
    assert gh_results.status_code == 200
    assert gh_results.json()["findings"]
