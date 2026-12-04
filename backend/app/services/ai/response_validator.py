import json
import re
from typing import Any

from pydantic import ValidationError

from backend.app.services.ai.ai_schemas import (
    CodeReviewResponse,
    FindingAIResponse,
    SecuritySummaryResponse,
)


class AIResponseValidationError(ValueError):
    pass


_FENCE_RE = re.compile(r"^```(?:json)?\s*([\s\S]*?)\s*```$", re.IGNORECASE)
_SEVERITY_CANONICAL = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Informational",
    "info": "Informational",
}
_CONFIDENCE_CANONICAL = {
    "low": "Low",
    "medium": "Medium",
    "high": "High",
}


def _strip_json_fences(raw: str) -> str:
    cleaned = raw.strip()
    match = _FENCE_RE.match(cleaned)
    if match:
        return match.group(1).strip()
    return cleaned


def _normalize_enum_fields(data: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(data)
    if isinstance(normalized.get("severity"), str):
        key = normalized["severity"].strip().lower()
        if key in _SEVERITY_CANONICAL:
            normalized["severity"] = _SEVERITY_CANONICAL[key]
    if isinstance(normalized.get("confidence"), str):
        key = normalized["confidence"].strip().lower()
        if key in _CONFIDENCE_CANONICAL:
            normalized["confidence"] = _CONFIDENCE_CANONICAL[key]
    if normalized.get("line_number") == 0:
        normalized["line_number"] = None
    return normalized


def parse_finding_response(raw: str, scanner_severity: str, scanner_type: str) -> FindingAIResponse:
    try:
        data = json.loads(_strip_json_fences(raw))
        if not isinstance(data, dict):
            raise TypeError("Expected JSON object")
        data = _normalize_enum_fields(data)
        response = FindingAIResponse.model_validate(data)
    except (json.JSONDecodeError, ValidationError, TypeError) as exc:
        raise AIResponseValidationError("The AI provider returned an invalid finding response") from exc

    if response.severity.lower() != scanner_severity.lower():
        raise AIResponseValidationError("The AI response changed the scanner severity")
    if response.vulnerability_type.strip().lower() != scanner_type.strip().lower():
        raise AIResponseValidationError("The AI response changed the scanner vulnerability type")
    return response


def parse_code_review_response(raw: str) -> CodeReviewResponse:
    try:
        data = json.loads(_strip_json_fences(raw))
        if not isinstance(data, dict):
            raise TypeError("Expected JSON object")
        candidates = data.get("candidates")
        if isinstance(candidates, list):
            data = dict(data)
            data["candidates"] = [
                _normalize_enum_fields(item) if isinstance(item, dict) else item
                for item in candidates
            ]
        return CodeReviewResponse.model_validate(data)
    except (json.JSONDecodeError, ValidationError, TypeError) as exc:
        raise AIResponseValidationError("The AI provider returned an invalid code-review response") from exc


def parse_summary_response(raw: str) -> SecuritySummaryResponse:
    try:
        data = json.loads(_strip_json_fences(raw))
        if not isinstance(data, dict):
            raise TypeError("Expected JSON object")
        return SecuritySummaryResponse.model_validate(data)
    except (json.JSONDecodeError, ValidationError, TypeError) as exc:
        raise AIResponseValidationError("The AI provider returned an invalid security-summary response") from exc
