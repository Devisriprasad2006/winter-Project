import logging
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel, Field
from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.core.security import get_current_user
from backend.app.core.limits import limiter
from backend.app.database.connection import get_db, get_session_factory
from backend.app.database.models import Recommendation, Scan, User, Vulnerability
from backend.app.database.schemas import ScanResponse, VulnerabilityResponse
from backend.app.services.ai.secure_code_lm import (
    SecureCodeLM,
    SecureCodeLMUnavailable,
)
from backend.app.services.ai.response_validator import AIResponseValidationError
from backend.app.services.ai.security_context import extract_code_context
from backend.app.services.ai.rule_based_analysis import build_rule_based_analysis
from backend.app.scanner.dependency_scanner import MANIFEST_FILES, scan_dependencies
from backend.app.scanner.github_scanner import GitHubScanError, fetch_github_repository_sources
from backend.app.scanner.scanner_manager import scan_source
from backend.app.services.risk_service import RISK_FORMULA, calculate_risk_score

router = APIRouter(prefix="/scans", tags=["Scans"])
SUPPORTED = {"java": ".java", "python": ".py"}
MAX_SOURCE_FILES = 20
logger = logging.getLogger(__name__)


def _safe_filename(filename: str | None, fallback: str) -> str:
    basename = (filename or "").replace("\\", "/").rsplit("/", 1)[-1]
    basename = "".join(character for character in basename if character.isprintable()).strip()
    return (basename or fallback)[:255]


def _owned_scan(db: Session, scan_id: str, user: User) -> Scan:
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == user.id))
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return scan


def process_scan(scan_id: str, sources: list[dict[str, str]], language: str) -> None:
    db = get_session_factory()()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = "processing"
        scan.ai_status = "processing"
        db.commit()
        settings = get_settings()
        all_warnings: list[str] = []
        total_lines = 0
        ai_enabled = settings.is_ai_enabled
        ai_attempted = False
        ai_succeeded = False
        lm = SecureCodeLM(settings) if ai_enabled else None

        for source_item in sources:
            source = source_item["source"]
            filename = source_item["filename"]
            source_lines = source.splitlines()
            total_lines += len(source_lines)
            if filename.lower() in MANIFEST_FILES:
                result = scan_dependencies(filename, source)
            else:
                result = scan_source(source, language, filename, settings.scan_timeout)
            all_warnings.extend(result["warnings"])

            existing_keys: set[tuple[str, str, int]] = set()
            existing_lines: set[tuple[str, int]] = set()
            for item in result["findings"]:
                existing_keys.add((
                    str(item["vulnerability_type"]).strip().lower(),
                    str(item["file_name"]),
                    int(item["line_number"]),
                ))
                existing_lines.add((str(item["file_name"]), int(item["line_number"])))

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
                ai_generated = False
                context = extract_code_context(source, int(item["line_number"]))
                analysis_input = {
                    **item,
                    "language": language,
                    "file_name": filename,
                    "line_number": int(item["line_number"]),
                }
                recommendation_data = build_rule_based_analysis(
                    analysis_input,
                    language,
                    context,
                )
                if lm is not None:
                    ai_attempted = True
                    try:
                        ai_response = lm.explain_finding(analysis_input, context)
                        fallback_cwe = recommendation_data["cwe_id"]
                        ai_cwe = ai_response.cwe_id
                        ai_cwe = (
                            ai_cwe.upper()
                            if ai_cwe and fallback_cwe and ai_cwe.upper() == fallback_cwe
                            else None
                        )
                        recommendation_data = {
                            "explanation": ai_response.summary,
                            "impact": ai_response.impact,
                            "recommendation": (
                                recommendation_data["recommendation"]
                                if recommendation_data["safe_remediation_override"]
                                else ai_response.recommendation
                            ),
                            "corrected_code": (
                                recommendation_data["corrected_code"]
                                if recommendation_data["safe_remediation_override"]
                                else ai_response.secure_code
                                or recommendation_data["corrected_code"]
                            ),
                            "analysis_details": {
                                **ai_response.model_dump(),
                                "secure_code": (
                                    recommendation_data["secure_code"]
                                    if recommendation_data["safe_remediation_override"]
                                    else ai_response.secure_code
                                    or recommendation_data["secure_code"]
                                ),
                                "secure_code_source": (
                                    recommendation_data["secure_code_source"]
                                    if recommendation_data["secure_code"]
                                    else "AI-generated; review before use"
                                    if ai_response.secure_code
                                    else "unavailable"
                                ),
                                "cwe_id": ai_cwe or fallback_cwe,
                                "why_vulnerable": (
                                    ai_response.why_vulnerable
                                    or build_rule_based_analysis(
                                        analysis_input,
                                        language,
                                        context,
                                    )["why_vulnerable"]
                                ),
                                "attack_scenario": (
                                    ai_response.attack_scenario
                                    or recommendation_data["attack_scenario"]
                                ),
                                "exploitation_conditions": (
                                    ai_response.exploitation_conditions
                                    or recommendation_data["exploitation_conditions"]
                                ),
                                "steps_to_fix": (
                                    ai_response.steps_to_fix
                                    or recommendation_data["steps_to_fix"]
                                ),
                                "security_best_practices": (
                                    ai_response.security_best_practices
                                    or recommendation_data["security_best_practices"]
                                ),
                                "references": recommendation_data["references"],
                            },
                        }
                        ai_generated = True
                        ai_succeeded = True
                    except (SecureCodeLMUnavailable, AIResponseValidationError) as exc:
                        logger.warning(
                            "AI explanation failed for scan_id=%s (%s: %s)",
                            scan_id,
                            type(exc).__name__,
                            exc,
                        )
                        ai_generated = False
                db.add(Recommendation(
                    vulnerability_id=finding.id,
                    explanation=recommendation_data["explanation"],
                    impact=recommendation_data["impact"],
                    secure_recommendation=recommendation_data["recommendation"],
                    corrected_code=recommendation_data["corrected_code"],
                    analysis_details=recommendation_data,
                    ai_generated=ai_generated,
                ))

            if lm is not None and source.strip():
                ai_attempted = True
                try:
                    review = lm.review_code(
                        language,
                        source,
                        existing_findings=result["findings"],
                        file_name=filename,
                    )
                    ai_succeeded = True
                    for candidate in review.candidates:
                        line_num = candidate.line_number
                        if line_num is None or line_num < 1 or line_num > len(source_lines):
                            logger.warning(
                                "Ignoring AI candidate without a valid source line for scan_id=%s",
                                scan_id,
                            )
                            continue
                        cand_key = (
                            candidate.vulnerability_type.strip().lower(),
                            filename,
                            line_num,
                        )
                        if cand_key in existing_keys:
                            continue
                        if (filename, line_num) in existing_lines and any(
                            k[1] == filename and k[2] == line_num and (
                                k[0] in cand_key[0] or cand_key[0] in k[0]
                            )
                            for k in existing_keys
                        ):
                            continue
                        existing_keys.add(cand_key)
                        existing_lines.add((filename, line_num))

                        snippet = candidate.code_snippet
                        if not snippet and 1 <= line_num <= len(source_lines):
                            snippet = source_lines[line_num - 1].strip()[:500]

                        candidate_input = {
                            "rule_id": candidate.rule_id,
                            "vulnerability_type": candidate.vulnerability_type,
                            "severity": candidate.severity,
                            "file_name": filename,
                            "line_number": line_num,
                            "description": candidate.description,
                            "scanner_source": "llm",
                            "status": "potential",
                            "code_snippet": snippet,
                            "language": language,
                        }
                        candidate_analysis = build_rule_based_analysis(
                            candidate_input,
                            language,
                            extract_code_context(source, line_num),
                        )
                        verified_cwe = candidate_analysis["cwe_id"]
                        candidate_rule_id = verified_cwe or "LLM-REVIEW"
                        candidate_details = candidate.model_dump()
                        for key in (
                            "root_cause",
                            "why_vulnerable",
                            "attack_scenario",
                            "exploitation_conditions",
                            "impact",
                            "steps_to_fix",
                            "security_best_practices",
                            "confidence",
                        ):
                            if candidate_details.get(key):
                                candidate_analysis[key] = candidate_details[key]
                        candidate_analysis["cwe_id"] = verified_cwe
                        if candidate.recommendation:
                            candidate_analysis["recommendation"] = candidate.recommendation
                        if candidate.secure_code and not candidate_analysis["secure_code"]:
                            candidate_analysis["secure_code"] = candidate.secure_code
                            candidate_analysis["secure_code_source"] = "AI-generated; review before use"

                        llm_finding = Vulnerability(
                            scan_id=scan.id,
                            rule_id=candidate_rule_id,
                            vulnerability_type=candidate.vulnerability_type[:100],
                            severity=candidate.severity,
                            file_name=filename,
                            line_number=line_num,
                            code_snippet=snippet,
                            description=candidate.description,
                            scanner_source="llm",
                            status="potential",
                        )
                        db.add(llm_finding)
                        db.flush()
                        db.add(Recommendation(
                            vulnerability_id=llm_finding.id,
                            explanation=candidate_analysis["explanation"],
                            impact=candidate_analysis["impact"],
                            secure_recommendation=(
                                candidate_analysis["recommendation"]
                                or candidate.recommendation
                                or "Review the finding in context and apply a secure implementation."
                            ),
                            corrected_code=candidate_analysis["secure_code"],
                            analysis_details=candidate_analysis.get(
                                "analysis_details",
                                candidate_analysis,
                            ),
                            ai_generated=review.ai_generated,
                        ))
                except (SecureCodeLMUnavailable, AIResponseValidationError) as exc:
                    logger.warning(
                        "AI code review failed for scan_id=%s (%s: %s)",
                        scan_id,
                        type(exc).__name__,
                        exc,
                    )

        db.flush()
        scan.lines_of_code = total_lines
        scan.risk_score = calculate_risk_score(scan.vulnerabilities)
        scan.status = "partially_completed" if all_warnings else "completed"
        if not ai_enabled:
            scan.ai_status = "unavailable"
        elif ai_succeeded:
            scan.ai_status = "completed"
        elif ai_attempted:
            scan.ai_status = "failed"
        else:
            scan.ai_status = "unavailable"
        scan.error_message = "; ".join(dict.fromkeys(all_warnings)) if all_warnings else None
        scan.completed_at = datetime.utcnow()
        db.commit()
    except Exception as exc:
        db.rollback()
        logger.error(
            "Scan processing failed for scan_id=%s (error_type=%s)",
            scan_id,
            type(exc).__name__,
        )
        scan = db.get(Scan, scan_id)
        if scan is not None:
            scan.status = "failed"
            scan.ai_status = "failed"
            scan.error_message = "Static analysis failed to complete"
            scan.completed_at = datetime.utcnow()
            db.commit()
    finally:
        db.close()


@router.post("", response_model=ScanResponse, status_code=status.HTTP_202_ACCEPTED)
@limiter.limit("10/minute")
async def start_scan(
    request: Request,
    background_tasks: BackgroundTasks,
    language: str = Form(...),
    code: str = Form(""),
    filename: str = Form("pasted-source"),
    files: list[UploadFile] = File(default=[]),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Scan:
    normalized_language = language.lower()
    if normalized_language not in SUPPORTED:
        raise HTTPException(status_code=400, detail="Only Java and Python scans are currently supported")

    if len(files) > MAX_SOURCE_FILES:
        raise HTTPException(status_code=413, detail=f"A scan can contain at most {MAX_SOURCE_FILES} files")

    source_items: list[dict[str, str]] = []
    settings = get_settings()
    total_bytes = 0
    for file in files:
        safe_filename = _safe_filename(file.filename, "uploaded-source")
        extension = Path(safe_filename).suffix.lower()
        if extension != SUPPORTED[normalized_language] and safe_filename.lower() not in MANIFEST_FILES:
            raise HTTPException(status_code=400, detail=f"File must use the {SUPPORTED[normalized_language]} extension or be a supported manifest")
        content = await file.read(settings.max_upload_size + 1)
        if not content:
            raise HTTPException(status_code=400, detail="Uploaded file is empty")
        if len(content) > settings.max_upload_size:
            raise HTTPException(status_code=413, detail="Uploaded file exceeds the size limit")
        total_bytes += len(content)
        if total_bytes > settings.max_upload_size:
            raise HTTPException(status_code=413, detail="Combined source content exceeds the scan size limit")
        try:
            source = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(status_code=400, detail="Uploaded file must be valid UTF-8 text") from exc
        source_items.append({"filename": safe_filename, "source": source})

    if code.strip():
        safe_filename = _safe_filename(filename, "pasted-source")
        code_bytes = len(code.encode("utf-8"))
        total_bytes += code_bytes
        if total_bytes > settings.max_upload_size:
            raise HTTPException(status_code=413, detail="Combined source content exceeds the scan size limit")
        if normalized_language == "java" and not safe_filename.lower().endswith(".java"):
            safe_filename = f"{safe_filename}.java"
        if normalized_language == "python" and not safe_filename.lower().endswith(".py"):
            safe_filename = f"{safe_filename}.py"
        source_items.append({"filename": safe_filename, "source": code})

    if not source_items:
        raise HTTPException(status_code=400, detail="Provide source code or upload a source file")

    scan_filename = (
        source_items[0]["filename"]
        if len(source_items) == 1
        else f"{len(source_items)} source files"
    )
    total_lines = sum(len(item["source"].splitlines()) for item in source_items)

    scan = Scan(
        user_id=current_user.id,
        filename=scan_filename,
        programming_language=normalized_language,
        status="pending",
        lines_of_code=total_lines,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    background_tasks.add_task(process_scan, scan.id, source_items, normalized_language)
    return scan


class GitHubScanRequest(BaseModel):
    repo_url: str = Field(min_length=10, max_length=300)
    branch: str = Field(default="main", min_length=1, max_length=120)
    language: str = Field(pattern="^(java|python)$")
    authorization_confirmed: bool
    github_token: str | None = Field(default=None, max_length=256)


@router.post("/github", response_model=ScanResponse, status_code=status.HTTP_202_ACCEPTED)
@limiter.limit("5/minute")
def start_github_scan(
    request: Request,
    payload: GitHubScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Scan:
    if not payload.authorization_confirmed:
        raise HTTPException(status_code=400, detail="Explicit repository scan authorization is required")
    settings = get_settings()
    try:
        source_items = fetch_github_repository_sources(
            repo_url=payload.repo_url,
            branch=payload.branch,
            language=payload.language,
            max_total_bytes=settings.max_upload_size,
            github_token=payload.github_token,
        )
    except GitHubScanError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    total_lines = sum(len(item["source"].splitlines()) for item in source_items)
    repo_label = payload.repo_url.rstrip("/").rsplit("/", 2)[-2:]
    scan_filename = f"{'/'.join(repo_label)}@{payload.branch}"[:255]

    scan = Scan(
        user_id=current_user.id,
        filename=scan_filename,
        programming_language=payload.language.lower(),
        status="pending",
        lines_of_code=total_lines,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    background_tasks.add_task(process_scan, scan.id, source_items, payload.language.lower())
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
    return {
        "status": scan.status,
        "error_message": scan.error_message,
        "ai_status": scan.ai_status,
    }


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
