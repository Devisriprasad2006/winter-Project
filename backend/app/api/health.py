from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: str
    version: str


router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse, summary="Check API health")
async def health_check() -> HealthResponse:
    """Return process liveness; this endpoint does not imply database readiness."""
    return HealthResponse(
        status="ok",
        service="secure-code-analyzer-api",
        version="0.1.0",
    )
