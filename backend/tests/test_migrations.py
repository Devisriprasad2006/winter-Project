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
    connection.execute("CREATE TABLE scans (id VARCHAR(36) PRIMARY KEY)")
    connection.execute("CREATE TABLE recommendations (id VARCHAR(36) PRIMARY KEY)")
    connection.commit()
    connection.close()

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{database_path.as_posix()}")
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    command.upgrade(config, "head")

    connection = sqlite3.connect(database_path)
    assert connection.execute("SELECT name FROM users WHERE id = 'existing-user'").fetchone()[0] == "Existing User"
    tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"scans", "vulnerabilities", "recommendations", "alembic_version"}.issubset(tables)
    scan_columns = {row[1] for row in connection.execute("PRAGMA table_info(scans)")}
    recommendation_columns = {row[1] for row in connection.execute("PRAGMA table_info(recommendations)")}
    assert "ai_status" in scan_columns
    assert "ai_generated" in recommendation_columns
    assert connection.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "20261203_01"
    connection.close()
