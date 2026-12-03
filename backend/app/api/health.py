from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.app.database.connection import get_db


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: str
    version: str


router = APIRouter(tags=["Health"])


def check_database(db: Session) -> None:
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is unavailable",
        ) from exc


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Check API and database readiness",
)
async def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    check_database(db)
    return HealthResponse(
        status="ok",
        service="secure-code-analyzer-api",
        version="0.1.0",
    )
