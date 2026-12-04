from io import BytesIO
from html import escape
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Response, status
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.security import get_current_user
from backend.app.database.connection import get_db
from backend.app.database.models import Scan, User

router = APIRouter(prefix="/reports", tags=["Reports"])


def _owned_scan(db: Session, scan_id: str, user: User) -> Scan:
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id))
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
            }
            for item in findings
        ],
        "disclaimer": "Findings are scanner-derived and may include false positives. This report is not a guarantee of security.",
    }


@router.get("/{scan_id}/download")
def download_report(scan_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> Response:
    scan = _owned_scan(db, scan_id, current_user)
    output = BytesIO()
    document = SimpleDocTemplate(output, pagesize=letter)
    styles = getSampleStyleSheet()
    content: list[object] = [
        Paragraph("Secure Code Analyzer Report", styles["Title"]),
        Paragraph(f"Scan ID: {scan.id}", styles["Normal"]),
        Paragraph(f"Scan date: {scan.created_at.isoformat()}", styles["Normal"]),
        Paragraph(f"File: {escape(scan.filename)}", styles["Normal"]),
        Paragraph(f"Language: {escape(scan.programming_language)}", styles["Normal"]),
        Paragraph(f"Status: {escape(scan.status)}", styles["Normal"]),
        Paragraph(f"Estimated risk score: {scan.risk_score}/100", styles["Normal"]),
        Paragraph(f"Total vulnerabilities: {len(scan.vulnerabilities)}", styles["Normal"]),
        Spacer(1, 12),
    ]
    counts = Counter(finding.severity.lower() for finding in scan.vulnerabilities)
    content.append(Paragraph(
        "Severity: "
        + ", ".join(
            f"{severity.title()} {counts[severity]}"
            for severity in ("critical", "high", "medium", "low", "informational")
        ),
        styles["Normal"],
    ))
    content.append(Spacer(1, 12))
    if scan.vulnerabilities:
        for finding in scan.vulnerabilities:
            content.extend([
                Paragraph(f"{escape(finding.severity)} - {escape(finding.vulnerability_type)}", styles["Heading3"]),
                Paragraph(f"Location: {escape(finding.file_name)}:{finding.line_number}", styles["Normal"]),
                Paragraph(f"Rule: {escape(finding.rule_id)}", styles["Normal"]),
                Paragraph(f"Scanner: {escape(finding.scanner_source)}", styles["Normal"]),
                Paragraph(escape(finding.description), styles["Normal"]),
                Paragraph(
                    "AI-generated explanation & recommendation"
                    if finding.recommendation and finding.recommendation.ai_generated
                    else "Fallback recommendation",
                    styles["Normal"],
                ),
                *(
                    [
                        Paragraph(f"Explanation: {escape(finding.recommendation.explanation)}", styles["Normal"]),
                        Paragraph(f"Impact: {escape(finding.recommendation.impact)}", styles["Normal"]),
                    ]
                    if finding.recommendation and finding.recommendation.ai_generated
                    else []
                ),
                Paragraph(
                    escape(
                        finding.recommendation.secure_recommendation
                        if finding.recommendation
                        else "Review this finding and apply an appropriate framework-specific fix."
                    ),
                    styles["Normal"],
                ),
                Spacer(1, 8),
            ])
    else:
        content.append(Paragraph("No scanner findings were reported.", styles["Normal"]))
    content.extend([
        Spacer(1, 12),
        Paragraph(
            "Security limitations: Scanner findings may be incomplete or false positives. "
            "No low-risk result or clean scan guarantees secure code.",
            styles["Normal"],
        ),
    ])
    document.build(content)
    pdf = output.getvalue()
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="security-report-{scan.id}.pdf"'},
    )
