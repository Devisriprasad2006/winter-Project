import json

from pydantic import ValidationError

from backend.app.services.ai.ai_schemas import (
    CodeReviewResponse,
    FindingAIResponse,
    SecuritySummaryResponse,
)


class AIResponseValidationError(ValueError):
    pass


def parse_finding_response(raw: str, scanner_severity: str, scanner_type: str) -> FindingAIResponse:
    try:
        data = json.loads(raw)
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
        data = json.loads(raw)
        return CodeReviewResponse.model_validate(data)
    except (json.JSONDecodeError, ValidationError, TypeError) as exc:
        raise AIResponseValidationError("The AI provider returned an invalid code-review response") from exc


def parse_summary_response(raw: str) -> SecuritySummaryResponse:
    try:
        data = json.loads(raw)
        return SecuritySummaryResponse.model_validate(data)
    except (json.JSONDecodeError, ValidationError, TypeError) as exc:
        raise AIResponseValidationError("The AI provider returned an invalid security-summary response") from exc
