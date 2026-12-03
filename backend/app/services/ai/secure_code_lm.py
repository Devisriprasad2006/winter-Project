from backend.app.core.config import Settings
from backend.app.services.ai.ai_schemas import (
    CodeReviewResponse,
    FindingAIResponse,
    SecuritySummaryResponse,
)
from backend.app.services.ai.ollama_provider import OllamaCloudProvider
from backend.app.services.ai.prompt_templates import (
    code_review_prompt,
    finding_explanation_prompt,
    security_summary_prompt,
)
from backend.app.services.ai.response_validator import (
    AIResponseValidationError,
    parse_code_review_response,
    parse_finding_response,
    parse_summary_response,
)
from backend.app.services.ai.security_context import redact_source


class SecureCodeLMUnavailable(RuntimeError):
    pass


class SecureCodeLM:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.provider = OllamaCloudProvider(settings)

    def explain_finding(
        self,
        finding: dict[str, object],
        source_context: str = "",
    ) -> FindingAIResponse:
        prompt = finding_explanation_prompt(finding, redact_source(source_context))
        try:
            raw = self.provider.generate([
                {"role": "system", "content": "Return only valid JSON. Never invent or confirm scanner findings."},
                {"role": "user", "content": prompt},
            ], response_format="json")
            return parse_finding_response(
                raw,
                scanner_severity=str(finding.get("severity", "Medium")),
                scanner_type=str(finding.get("vulnerability_type", "")),
            )
        except AIResponseValidationError:
            raise
        except Exception as exc:
            raise SecureCodeLMUnavailable("SecureCodeLM provider is unavailable") from exc

    def review_code(self, language: str, source_context: str) -> CodeReviewResponse:
        prompt = code_review_prompt(language, redact_source(source_context))
        try:
            raw = self.provider.generate([
                {"role": "system", "content": "Return only valid JSON. All findings are candidate findings, not confirmed scanner findings."},
                {"role": "user", "content": prompt},
            ], response_format="json")
            return parse_code_review_response(raw)
        except AIResponseValidationError:
            raise
        except Exception as exc:
            raise SecureCodeLMUnavailable("SecureCodeLM provider is unavailable") from exc

    def summarize(self, scan_data: dict[str, object]) -> SecuritySummaryResponse:
        prompt = security_summary_prompt(scan_data)
        try:
            raw = self.provider.generate([
                {"role": "system", "content": "Return only valid JSON. Use only the supplied scan data."},
                {"role": "user", "content": prompt},
            ], response_format="json")
            return parse_summary_response(raw)
        except AIResponseValidationError:
            raise
        except Exception as exc:
            raise SecureCodeLMUnavailable("SecureCodeLM provider is unavailable") from exc
