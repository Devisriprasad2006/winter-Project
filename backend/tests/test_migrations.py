import sqlite3
from pathlib import Path

from alembic import command
from alembic.config import Config
import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_initial_migration_creates_schema_without_removing_existing_users(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    database_path = tmp_path / "existing.sqlite"
    connection = sqlite3.connect(database_path)
    connection.execute(
        "CREATE TABLE users ("
        "id VARCHAR(36) PRIMARY KEY, name VARCHAR(100) NOT NULL, "
        "email VARCHAR(254) NOT NULL UNIQUE, password_hash VARCHAR(255) NOT NULL, "
        "created_at DATETIME NOT NULL)"
    )
    connection.execute(
        "INSERT INTO users (id, name, email, password_hash, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        ("existing-user", "Existing User", "existing@example.test", "hash", "2026-01-01"),
    )
    connection.execute(
        "CREATE TABLE scans ("
        "id VARCHAR(36) PRIMARY KEY, user_id VARCHAR(36) NOT NULL, "
        "filename VARCHAR(255) NOT NULL, programming_language VARCHAR(20) NOT NULL, "
        "status VARCHAR(20) NOT NULL, lines_of_code INTEGER NOT NULL, risk_score INTEGER NOT NULL, "
        "error_message TEXT, created_at DATETIME NOT NULL, completed_at DATETIME)"
    )
    connection.execute(
        "INSERT INTO scans (id, user_id, filename, programming_language, status, "
        "lines_of_code, risk_score, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("existing-scan", "existing-user", "app.py", "python", "completed", 2, 8, "2026-01-01"),
    )
    connection.execute(
        "CREATE TABLE vulnerabilities ("
        "id VARCHAR(36) PRIMARY KEY, scan_id VARCHAR(36) NOT NULL, rule_id VARCHAR(255) NOT NULL, "
        "vulnerability_type VARCHAR(100) NOT NULL, severity VARCHAR(20) NOT NULL, "
        "file_name VARCHAR(255) NOT NULL, line_number INTEGER NOT NULL, code_snippet TEXT, "
        "description TEXT NOT NULL, scanner_source VARCHAR(50) NOT NULL, status VARCHAR(20) NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE recommendations ("
        "id VARCHAR(36) PRIMARY KEY, vulnerability_id VARCHAR(36) NOT NULL UNIQUE, "
        "explanation TEXT NOT NULL, impact TEXT NOT NULL, secure_recommendation TEXT NOT NULL, "
        "corrected_code TEXT, created_at DATETIME NOT NULL)"
    )
    connection.execute(
        "INSERT INTO vulnerabilities (id, scan_id, rule_id, vulnerability_type, severity, "
        "file_name, line_number, description, scanner_source, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("existing-finding", "existing-scan", "B105", "Hardcoded Credentials", "Medium",
         "app.py", 2, "Potential credential", "bandit", "open"),
    )
    connection.execute(
        "INSERT INTO recommendations (id, vulnerability_id, explanation, impact, "
        "secure_recommendation, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        ("existing-recommendation", "existing-finding", "Review the value", "Exposure",
         "Use an environment variable", "2026-01-01"),
    )
    connection.commit()
    connection.close()

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{database_path.as_posix()}")
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    command.upgrade(config, "head")

    connection = sqlite3.connect(database_path)
    assert connection.execute("SELECT name FROM users WHERE id = 'existing-user'").fetchone()[0] == "Existing User"
    assert connection.execute("SELECT filename FROM scans WHERE id = 'existing-scan'").fetchone()[0] == "app.py"
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"scans", "vulnerabilities", "recommendations", "password_reset_tokens", "alembic_version"}.issubset(tables)
    scan_columns = {row[1] for row in connection.execute("PRAGMA table_info(scans)")}
    recommendation_columns = {row[1] for row in connection.execute("PRAGMA table_info(recommendations)")}
    assert "ai_status" in scan_columns
    assert "ai_generated" in recommendation_columns
    assert "analysis_details" in recommendation_columns
    assert connection.execute("SELECT ai_status FROM scans WHERE id = 'existing-scan'").fetchone()[0] == "unavailable"
    assert connection.execute(
        "SELECT ai_generated FROM recommendations WHERE id = 'existing-recommendation'"
    ).fetchone()[0] == 0
    assert connection.execute(
        "SELECT analysis_details FROM recommendations WHERE id = 'existing-recommendation'"
    ).fetchone()[0] is None
    assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "20261208_03"
    connection.close()

    with pytest.raises(RuntimeError, match="Automatic rollback is disabled"):
        command.downgrade(config, "base")

    connection = sqlite3.connect(database_path)
    assert connection.execute("SELECT name FROM users WHERE id = 'existing-user'").fetchone()[0] == "Existing User"
    assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "20261208_03"
    connection.close()


def test_fresh_migration_creates_schema_and_blocks_destructive_downgrade(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    database_path = tmp_path / "fresh.sqlite"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{database_path.as_posix()}")
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    command.upgrade(config, "head")

    connection = sqlite3.connect(database_path)
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"users", "scans", "vulnerabilities", "recommendations", "password_reset_tokens", "alembic_version"}.issubset(tables)
    assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "20261208_03"
    connection.close()

    with pytest.raises(RuntimeError, match="Automatic rollback is disabled"):
        command.downgrade(config, "base")
