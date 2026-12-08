from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.core.limits import limiter
from backend.app.core.security import get_current_user
from backend.app.database.connection import get_db
from backend.app.database.models import Recommendation, Scan, User, Vulnerability
from backend.app.services.ai.ai_schemas import (
    CodeReviewResponse,
    FindingAIResponse,
    SecuritySummaryResponse,
)
from backend.app.services.ai.provider_factory import get_ai_provider
from backend.app.services.ai.response_validator import AIResponseValidationError
from backend.app.services.ai.secure_code_lm import SecureCodeLM, SecureCodeLMUnavailable

router = APIRouter(prefix="/ai", tags=["SecureCodeLM"])


class CodeReviewRequest(BaseModel):
    language: str = Field(pattern="^(java|python)$")
    source: str = Field(min_length=1, max_length=12000)


@router.get("/status")
def ai_status(current_user: User = Depends(get_current_user)) -> dict[str, object]:
    settings = get_settings()
    if not settings.is_ai_enabled:
        return {
            "provider": settings.llm_provider,
            "model": None,
            "configured": False,
            "status": "disabled",
            "note": "Static scanning remains available without AI analysis.",
        }

    provider = get_ai_provider(settings)
    provider_health = provider.health()
    provider_health["note"] = (
        "Static scanning remains available without AI analysis."
        if provider_health["status"] != "configured"
        else "AI provider configuration is present; a live model call is not implied."
    )
    return provider_health


def _owned_finding(db: Session, finding_id: str, user: User) -> Vulnerability:
    finding = db.scalar(
        select(Vulnerability)
        .join(Vulnerability.scan)
        .where(Vulnerability.id == finding_id, Vulnerability.scan.has(user_id=user.id))
    )
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    return finding


def _owned_scan(db: Session, scan_id: str, user: User) -> Scan:
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id))
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return scan


@router.post("/findings/{finding_id}/explain", response_model=FindingAIResponse)
@limiter.limit("20/minute")
def explain_finding(
    request: Request,
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> FindingAIResponse:
    finding = _owned_finding(db, finding_id, current_user)
    payload = {
        "rule_id": finding.rule_id,
        "vulnerability_type": finding.vulnerability_type,
        "severity": finding.severity,
        "file_name": finding.file_name,
        "line_number": finding.line_number,
        "description": finding.description,
        "scanner_source": finding.scanner_source,
        "status": finding.status,
        "language": finding.scan.programming_language,
        "code_snippet": finding.code_snippet,
    }
    try:
        source_context = (
            f"L{finding.line_number}: {finding.code_snippet}"
            if finding.code_snippet
            else ""
        )
        ai_response = SecureCodeLM(get_settings()).explain_finding(payload, source_context)
    except SecureCodeLMUnavailable as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except AIResponseValidationError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    explanation_text = (
        f"{ai_response.summary}\n\nRoot cause: {ai_response.root_cause}"
        if ai_response.root_cause
        else ai_response.summary
    )
    if finding.recommendation is None:
        db.add(Recommendation(
            vulnerability_id=finding.id,
            explanation=explanation_text,
            impact=ai_response.impact,
            secure_recommendation=ai_response.recommendation,
            corrected_code=ai_response.secure_code,
            analysis_details=ai_response.model_dump(),
            ai_generated=True,
        ))
    else:
        finding.recommendation.explanation = explanation_text
        finding.recommendation.impact = ai_response.impact
        finding.recommendation.secure_recommendation = ai_response.recommendation
        finding.recommendation.corrected_code = ai_response.secure_code
        finding.recommendation.analysis_details = ai_response.model_dump()
        finding.recommendation.ai_generated = True
    db.commit()
    return ai_response


@router.post("/analyze", response_model=CodeReviewResponse)
@limiter.limit("20/minute")
def analyze_code(
    request: Request,
    payload: CodeReviewRequest,
    current_user: User = Depends(get_current_user),
) -> CodeReviewResponse:
    try:
        return SecureCodeLM(get_settings()).review_code(payload.language, payload.source)
    except SecureCodeLMUnavailable as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except AIResponseValidationError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc


@router.post("/scans/{scan_id}/review", response_model=CodeReviewResponse)
@limiter.limit("20/minute")
def review_code(
    request: Request,
    scan_id: str,
    payload: CodeReviewRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CodeReviewResponse:
    scan = _owned_scan(db, scan_id, current_user)
    existing_findings = [
        {
            "rule_id": item.rule_id,
            "vulnerability_type": item.vulnerability_type,
            "severity": item.severity,
            "file_name": item.file_name,
            "line_number": item.line_number,
        }
        for item in scan.vulnerabilities
    ]
    try:
        return SecureCodeLM(get_settings()).review_code(
            payload.language,
            payload.source,
            existing_findings=existing_findings,
        )
    except SecureCodeLMUnavailable as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except AIResponseValidationError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc


@router.post("/scans/{scan_id}/summary", response_model=SecuritySummaryResponse)
@limiter.limit("20/minute")
def summarize_scan(
    request: Request,
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> SecuritySummaryResponse:
    scan = _owned_scan(db, scan_id, current_user)
    severity_counts: dict[str, int] = {}
    for finding in scan.vulnerabilities:
        severity_counts[finding.severity.lower()] = severity_counts.get(finding.severity.lower(), 0) + 1
    scan_data = {
        "scan_id": scan.id,
        "filename": scan.filename,
        "language": scan.programming_language,
        "status": scan.status,
        "risk_score": scan.risk_score,
        "severity_counts": severity_counts,
        "findings": [
            {
                "rule_id": finding.rule_id,
                "vulnerability_type": finding.vulnerability_type,
                "severity": finding.severity,
                "file_name": finding.file_name,
                "line_number": finding.line_number,
                "scanner_source": finding.scanner_source,
            }
            for finding in scan.vulnerabilities
        ],
    }
    try:
        return SecureCodeLM(get_settings()).summarize(scan_data)
    except SecureCodeLMUnavailable as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except AIResponseValidationError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
