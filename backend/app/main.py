from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.health import router as health_router
from backend.app.api.auth_routes import router as auth_router
from backend.app.api.scan_routes import router as scan_router
from backend.app.api.history_routes import router as history_router
from backend.app.api.vulnerability_routes import router as vulnerability_router
from backend.app.api.dashboard_routes import router as dashboard_router
from backend.app.api.report_routes import router as report_router
from backend.app.core.config import Settings, get_settings
from backend.app.database.connection import Base, engine
from backend.app.database import models as _models  # noqa: F401


def create_app(settings: Settings | None = None) -> FastAPI:
    configuration = settings or get_settings()
    is_development = configuration.app_env != "production"

    application = FastAPI(
        title="Secure Code Analyzer API",
        description=(
            "Secure Code Analyzer API with authentication, scanner findings, "
            "dashboard analytics, and report downloads."
        ),
        version="0.1.0",
        docs_url="/docs" if is_development else None,
        redoc_url="/redoc" if is_development else None,
        openapi_url="/openapi.json" if is_development else None,
    )
    application.state.settings = configuration
    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(configuration.cors_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        allow_headers=["Accept", "Authorization", "Content-Type"],
    )

    application.include_router(health_router, prefix=configuration.api_v1_prefix)
    application.include_router(auth_router, prefix=configuration.api_v1_prefix)
    application.include_router(scan_router, prefix=configuration.api_v1_prefix)
    application.include_router(history_router, prefix=configuration.api_v1_prefix)
    application.include_router(vulnerability_router, prefix=configuration.api_v1_prefix)
    application.include_router(dashboard_router, prefix=configuration.api_v1_prefix)
    application.include_router(report_router, prefix=configuration.api_v1_prefix)

    @application.on_event("startup")
    async def initialize_database() -> None:
        Base.metadata.create_all(bind=engine)

    @application.get("/health", include_in_schema=False)
    async def liveness_check() -> dict[str, str]:
        return {"status": "ok"}

    return application


app = create_app()
