from collections import Counter
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.security import get_current_user
from backend.app.database.connection import get_db
from backend.app.database.models import Scan, User, Vulnerability

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("")
def dashboard(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> dict[str, object]:
    scans = list(db.scalars(
        select(Scan).where(Scan.user_id == current_user.id).order_by(Scan.created_at.desc())
    ))
    findings = list(db.scalars(
        select(Vulnerability)
        .join(Vulnerability.scan)
        .where(Vulnerability.scan.has(user_id=current_user.id))
    ))
    severity_counts = Counter(finding.severity.lower() for finding in findings)
    language_counts = Counter(scan.programming_language for scan in scans)

    now = datetime.utcnow()
    activity: dict[str, int] = {}
    for day in range(30):
        date = (now - timedelta(days=29 - day)).date().isoformat()
        activity[date] = 0
    for scan in scans:
        key = scan.created_at.date().isoformat()
        if key in activity:
            activity[key] += 1

    completed = [scan for scan in scans if scan.status in {"completed", "partially_completed"}]
    failed = [scan for scan in scans if scan.status == "failed"]
    average_score = round(sum(scan.risk_score for scan in completed) / len(completed)) if completed else 0
    return {
        "total_scans": len(scans),
        "total_vulnerabilities": len(findings),
        "severity_counts": {
            "critical": severity_counts["critical"],
            "high": severity_counts["high"],
            "medium": severity_counts["medium"],
            "low": severity_counts["low"],
            "informational": severity_counts["informational"],
        },
        "language_distribution": dict(language_counts),
        "completed_scans": len(completed),
        "failed_scans": len(failed),
        "recent_scans": [
            {
                "id": scan.id,
                "filename": scan.filename,
                "programming_language": scan.programming_language,
                "status": scan.status,
                "risk_score": scan.risk_score,
                "created_at": scan.created_at.isoformat(),
            }
            for scan in scans[:5]
        ],
        "scan_activity": [{"date": date, "scans": count} for date, count in activity.items()],
        "risk_score_trends": [
            {
                "date": scan.created_at.date().isoformat(),
                "risk_score": scan.risk_score,
            }
            for scan in reversed(completed)
        ],
        "average_risk_score": average_score,
    }
