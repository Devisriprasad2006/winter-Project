from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from backend.app.core.security import get_current_user
from backend.app.database.connection import get_db
from backend.app.database.models import Scan, User, Vulnerability
from backend.app.services.ai.security_context import redact_source
from backend.app.services.report_pdf import generate_security_report

router = APIRouter(prefix="/reports", tags=["Reports"])


def _owned_scan(db: Session, scan_id: str, user: User) -> Scan:
    scan = db.scalar(
        select(Scan)
        .options(
            selectinload(Scan.vulnerabilities).selectinload(Vulnerability.recommendation)
        )
        .where(Scan.id == scan_id, Scan.user_id == user.id)
    )
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    return scan


@router.get("/{scan_id}")
def report_preview(scan_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> dict[str, object]:
    scan = _owned_scan(db, scan_id, current_user)
    findings = scan.vulnerabilities
    return {
        "scan_id": scan.id,
        "filename": scan.filename,
        "language": scan.programming_language,
        "status": scan.status,
        "created_at": scan.created_at,
        "risk_score": scan.risk_score,
        "total_findings": len(findings),
        "findings": [
            {
                "id": item.id,
                "severity": item.severity,
                "type": item.vulnerability_type,
                "file": item.file_name,
                "line": item.line_number,
                "description": item.description,
                "scanner_source": item.scanner_source,
                "recommendation": item.recommendation.secure_recommendation if item.recommendation else None,
                "ai_generated": item.recommendation.ai_generated if item.recommendation else False,
                "code_snippet": (
                    redact_source(item.code_snippet, max_chars=500)
                    if item.code_snippet
                    else None
                ),
                "explanation": item.recommendation.explanation if item.recommendation else None,
                "impact": item.recommendation.impact if item.recommendation else None,
                "corrected_code": (
                    redact_source(
                        item.recommendation.corrected_code,
                        max_chars=max(len(item.recommendation.corrected_code), 4000),
                    )
                    if item.recommendation and item.recommendation.corrected_code
                    else None
                ),
                "analysis_details": item.recommendation.analysis_details if item.recommendation else None,
                "rule_id": item.rule_id,
                "status": item.status,
            }
            for item in findings
        ],
        "disclaimer": "Findings are scanner-derived and may include false positives. This report is not a guarantee of security.",
    }


@router.get("/{scan_id}/download")
def download_report(scan_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> Response:
    scan = _owned_scan(db, scan_id, current_user)
    pdf = generate_security_report(scan)
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="security-report-{scan.id}.pdf"'},
    )
