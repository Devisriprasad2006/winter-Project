from unittest.mock import Mock

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.app.api.health import check_database
from backend.app.core.config import Settings
from backend.app.database.connection import engine, normalize_database_url
from backend.app.main import app

client = TestClient(app)


def test_root_and_versioned_health() -> None:
    assert client.get("/health").status_code == 200
    assert client.get("/api/v1/health").status_code == 200


def test_health_returns_service_unavailable_when_database_is_down() -> None:
    db = Mock(spec=Session)
    db.execute.side_effect = SQLAlchemyError("database connection failed")

    with pytest.raises(HTTPException) as error:
        check_database(db)
    assert error.value.status_code == 503
    assert error.value.detail == "Database is unavailable"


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
    assert normalize_database_url("postgresql+psycopg://user:pass@db/app") == "postgresql+psycopg://user:pass@db/app"
    assert normalize_database_url("sqlite:///./local.db") == "sqlite:///./local.db"


def test_configured_database_engine_can_connect() -> None:
    with engine.connect() as connection:
        assert connection.scalar(text("SELECT 1")) == 1


def test_production_settings_require_a_real_secret_and_postgresql() -> None:
    with pytest.raises(ValidationError, match="JWT_SECRET_KEY"):
        Settings(app_env="production")
    with pytest.raises(ValidationError, match="PostgreSQL"):
        Settings(
            app_env="production",
            database_url="sqlite:///./production.db",
            jwt_secret_key="a-real-secret-key-with-at-least-thirty-two-characters",
        )
    production = Settings(
        app_env="production",
        database_url="postgresql+psycopg://user:pass@db/app",
        jwt_secret_key="a-real-secret-key-with-at-least-thirty-two-characters",
    )
    assert production.app_env == "production"
