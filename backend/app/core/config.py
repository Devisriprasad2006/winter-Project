import os
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True)

    app_env: Literal["development", "test", "production"] = "development"
    api_v1_prefix: str = "/api/v1"
    cors_origins: tuple[str, ...] = Field(
        default=("http://localhost:5173", "http://127.0.0.1:5173")
    )
    log_level: Literal["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"] = "INFO"
    database_url: str = "sqlite:///./secure_analyzer.db"
    jwt_secret_key: str = "change-this-development-secret-at-least-32-characters"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = Field(default=60, ge=1, le=1440)
    max_upload_size: int = Field(default=10 * 1024 * 1024, ge=1024, le=50 * 1024 * 1024)
    scan_timeout: int = Field(default=120, ge=10, le=600)
    llm_provider: Literal["none", "ollama", "gemini", "hosted"] = "none"
    llm_model: str | None = None
    ollama_base_url: str = "https://ollama.com/v1"
    ollama_model: str = "deepseek-v4.1-flash"
    ollama_api_key: str | None = None
    ollama_timeout_seconds: int = Field(default=30, ge=5, le=180)
    gemini_base_url: str = "https://generativelanguage.googleapis.com/v1beta"
    gemini_model: str = "gemini-3.5-flash-lite"
    gemini_api_key: str | None = None
    gemini_timeout_seconds: int = Field(default=30, ge=5, le=180)
    smtp_host: str | None = None
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_from_email: str | None = None

    @property
    def is_ai_enabled(self) -> bool:
        return self.llm_provider != "none"

    @property
    def active_llm_provider(self) -> Literal["none", "ollama", "gemini"]:
        if self.llm_provider == "none":
            return "none"
        if self.llm_provider == "gemini":
            return "gemini"
        if self.llm_provider == "ollama":
            return "ollama"
        if self.gemini_api_key and not self.ollama_api_key:
            return "gemini"
        return "ollama"

    @field_validator("jwt_secret_key")
    @classmethod
    def validate_jwt_secret(cls, value: str) -> str:
        if len(value) < 32:
            raise ValueError("JWT secret must contain at least 32 characters")
        return value

    @field_validator("api_v1_prefix")
    @classmethod
    def validate_api_prefix(cls, value: str) -> str:
        if not value.startswith("/") or value == "/" or value.endswith("/") or "//" in value:
            raise ValueError("API prefix must be an absolute path without a trailing slash")
        return value

    @field_validator("cors_origins", mode="before")
    @classmethod
    def validate_cors_origins(cls, value: object) -> tuple[str, ...]:
        if isinstance(value, str):
            origins = value.split(",")
        elif isinstance(value, (tuple, list)):
            origins = list(value)
        else:
            raise ValueError("CORS origins must be a comma-separated string or list")

        normalized: list[str] = []
        for origin_value in origins:
            if not isinstance(origin_value, str):
                raise ValueError("Each CORS origin must be a string")
            origin = origin_value.strip().rstrip("/")
            parsed = urlsplit(origin)
            if (
                not origin
                or origin == "*"
                or parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.path
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError("CORS entries must be explicit HTTP(S) origins without paths")
            if origin not in normalized:
                normalized.append(origin)

        if not normalized:
            raise ValueError("At least one explicit CORS origin is required")
        return tuple(normalized)

    @model_validator(mode="after")
    def validate_production_settings(self) -> "Settings":
        if self.app_env == "production":
            if self.jwt_secret_key == "change-this-development-secret-at-least-32-characters":
                raise ValueError("JWT_SECRET_KEY must be configured for production")
            if not self.database_url.startswith(
                ("postgres://", "postgresql://", "postgresql+psycopg://")
            ):
                raise ValueError("Production requires a PostgreSQL DATABASE_URL")
        return self


def get_settings() -> Settings:
    """Load project-local environment settings and validate their values."""
    project_root = Path(__file__).resolve().parents[3]
    load_dotenv(project_root / ".env", override=False)

    origins = os.getenv(
        "FRONTEND_URL",
        "http://localhost:5173,http://127.0.0.1:5173",
    )
    raw_provider = os.getenv("LLM_PROVIDER", "none").strip().lower()
    provider_aliases = {
        "google": "gemini",
        "google_ai_studio": "gemini",
        "google-ai-studio": "gemini",
        "aistudio": "gemini",
    }
    llm_provider = provider_aliases.get(raw_provider, raw_provider)
    llm_model = os.getenv("LLM_MODEL") or None
    ollama_model = os.getenv("OLLAMA_MODEL") or llm_model or "deepseek-v4.1-flash"
    gemini_model = os.getenv("GEMINI_MODEL") or llm_model or "gemini-3.5-flash-lite"
    gemini_api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or None
    gemini_timeout = int(
        os.getenv("GEMINI_TIMEOUT_SECONDS")
        or os.getenv("LLM_TIMEOUT_SECONDS")
        or "30"
    )
    return Settings(
        app_env=os.getenv("APP_ENV", "development"),
        api_v1_prefix=os.getenv("API_V1_PREFIX", "/api/v1"),
        cors_origins=origins,
        log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
        database_url=os.getenv("DATABASE_URL", "sqlite:///./secure_analyzer.db"),
        jwt_secret_key=os.getenv(
            "JWT_SECRET_KEY",
            "change-this-development-secret-at-least-32-characters",
        ),
        jwt_algorithm=os.getenv("JWT_ALGORITHM", "HS256"),
        access_token_expire_minutes=int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60")),
        max_upload_size=int(os.getenv("MAX_UPLOAD_SIZE", str(10 * 1024 * 1024))),
        scan_timeout=int(os.getenv("SCAN_TIMEOUT", "120")),
        llm_provider=llm_provider,
        llm_model=llm_model,
        ollama_base_url=os.getenv("OLLAMA_BASE_URL", "https://ollama.com/v1"),
        ollama_model=ollama_model,
        ollama_api_key=os.getenv("OLLAMA_API_KEY") or None,
        ollama_timeout_seconds=int(os.getenv("OLLAMA_TIMEOUT_SECONDS", "30")),
        gemini_base_url=os.getenv(
            "GEMINI_BASE_URL",
            "https://generativelanguage.googleapis.com/v1beta",
        ),
        gemini_model=gemini_model,
        gemini_api_key=gemini_api_key,
        gemini_timeout_seconds=gemini_timeout,
        smtp_host=os.getenv("SMTP_HOST") or None,
        smtp_port=int(os.getenv("SMTP_PORT", "587")),
        smtp_username=os.getenv("SMTP_USERNAME") or None,
        smtp_password=os.getenv("SMTP_PASSWORD") or None,
        smtp_from_email=os.getenv("SMTP_FROM_EMAIL") or None,
    )
