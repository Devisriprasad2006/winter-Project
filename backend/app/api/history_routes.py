from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.security import get_current_user
from backend.app.database.connection import get_db
from backend.app.database.models import Scan, User
from backend.app.database.schemas import ScanResponse

router = APIRouter(prefix="/history", tags=["History"])


@router.get("", response_model=list[ScanResponse])
def history(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> list[Scan]:
    return list(db.scalars(
        select(Scan).where(Scan.user_id == current_user.id).order_by(Scan.created_at.desc())
    ))
