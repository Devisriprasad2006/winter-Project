from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.core.security import get_current_user
from backend.app.database.connection import get_db, get_session_factory
from backend.app.database.models import Recommendation, Scan, User, Vulnerability
from backend.app.database.schemas import ScanResponse, VulnerabilityResponse
from backend.app.intelligence.llm_service import generate_recommendation
from backend.app.scanner.scanner_manager import scan_source
from backend.app.services.risk_service import RISK_FORMULA, calculate_risk_score

router = APIRouter(prefix="/scans", tags=["Scans"])
SUPPORTED = {"java": ".java", "python": ".py"}


def _owned_scan(db: Session, scan_id: str, user: User) -> Scan:
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id))
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return scan


def process_scan(scan_id: str, source: str, language: str, filename: str) -> None:
    db = get_session_factory()()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = "processing"
        db.commit()
        settings = get_settings()
        result = scan_source(source, language, filename, settings.scan_timeout)
        scan.lines_of_code = len(source.splitlines())

        for item in result["findings"]:
            finding = Vulnerability(
                scan_id=scan.id,
                rule_id=item["rule_id"],
                vulnerability_type=item["vulnerability_type"],
                severity=item["severity"],
                file_name=item["file_name"],
                line_number=item["line_number"],
                code_snippet=item["code_snippet"],
                description=item["description"],
                scanner_source=item["scanner_source"],
                status=item["status"],
            )
            db.add(finding)
            db.flush()
            recommendation = generate_recommendation(item)
            db.add(Recommendation(
                vulnerability_id=finding.id,
                explanation=recommendation["explanation"] or "",
                impact=recommendation["impact"] or "",
                secure_recommendation=recommendation["secure_recommendation"] or "",
                corrected_code=recommendation["corrected_code"],
            ))

        db.flush()
        scan.risk_score = calculate_risk_score(scan.vulnerabilities)
        scan.status = "partially_completed" if result["warnings"] else "completed"
        scan.error_message = "; ".join(result["warnings"]) if result["warnings"] else None
        scan.completed_at = datetime.utcnow()
        db.commit()
    except Exception as exc:
        db.rollback()
        scan = db.get(Scan, scan_id)
        if scan is not None:
            scan.status = "failed"
            scan.error_message = "Static analysis failed to complete"
            scan.completed_at = datetime.utcnow()
            db.commit()
    finally:
        db.close()


@router.post("", response_model=ScanResponse, status_code=status.HTTP_202_ACCEPTED)
async def start_scan(
    background_tasks: BackgroundTasks,
    language: str = Form(...),
    code: str = Form(""),
    filename: str = Form("pasted-source"),
    file: UploadFile | None = File(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Scan:
    normalized_language = language.lower()
    if normalized_language not in SUPPORTED:
        raise HTTPException(status_code=400, detail="Only Java and Python scans are currently supported")

    source = code
    safe_filename = Path(filename).name or "pasted-source"
    if file is not None:
        settings = get_settings()
        safe_filename = Path(file.filename or "uploaded-source").name
        extension = Path(safe_filename).suffix.lower()
        if extension != SUPPORTED[normalized_language]:
            raise HTTPException(status_code=400, detail=f"File must use the {SUPPORTED[normalized_language]} extension")
        content = await file.read(settings.max_upload_size + 1)
        if not content:
            raise HTTPException(status_code=400, detail="Uploaded file is empty")
        if len(content) > settings.max_upload_size:
            raise HTTPException(status_code=413, detail="Uploaded file exceeds the size limit")
        try:
            source = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(status_code=400, detail="Uploaded file must be valid UTF-8 text") from exc
    elif not source.strip():
        raise HTTPException(status_code=400, detail="Provide source code or upload a source file")

    if normalized_language == "java" and not safe_filename.lower().endswith(".java"):
        safe_filename = f"{safe_filename}.java"
    if normalized_language == "python" and not safe_filename.lower().endswith(".py"):
        safe_filename = f"{safe_filename}.py"

    scan = Scan(
        user_id=current_user.id,
        filename=safe_filename,
        programming_language=normalized_language,
        status="pending",
        lines_of_code=len(source.splitlines()),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    background_tasks.add_task(process_scan, scan.id, source, normalized_language, safe_filename)
    return scan


@router.get("", response_model=list[ScanResponse])
def list_scans(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> list[Scan]:
    return list(db.scalars(select(Scan).where(Scan.user_id == current_user.id).order_by(Scan.created_at.desc())))


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> Scan:
    return _owned_scan(db, scan_id, current_user)


@router.get("/{scan_id}/status")
def get_status(scan_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> dict[str, str | None]:
    scan = _owned_scan(db, scan_id, current_user)
    return {"status": scan.status, "error_message": scan.error_message}


@router.get("/{scan_id}/results")
def get_results(scan_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> dict[str, object]:
    scan = _owned_scan(db, scan_id, current_user)
    return {
        "scan": ScanResponse.model_validate(scan),
        "risk_formula": RISK_FORMULA,
        "findings": [VulnerabilityResponse.model_validate(item) for item in scan.vulnerabilities],
    }


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(scan_id: str, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)) -> None:
    scan = _owned_scan(db, scan_id, current_user)
    db.delete(scan)
    db.commit()
