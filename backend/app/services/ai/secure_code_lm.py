from backend.app.core.config import Settings
from backend.app.services.ai.ai_schemas import (
    CodeReviewResponse,
    FindingAIResponse,
    SecuritySummaryResponse,
)
from backend.app.services.ai.base_provider import AIProvider, AIProviderError
from backend.app.services.ai.prompt_templates import (
    code_review_prompt,
    finding_explanation_prompt,
    security_summary_prompt,
)
from backend.app.services.ai.provider_factory import get_ai_provider
from backend.app.services.ai.response_validator import (
    AIResponseValidationError,
    parse_code_review_response,
    parse_finding_response,
    parse_summary_response,
)
from backend.app.services.ai.security_context import format_numbered_source, redact_source


class SecureCodeLMUnavailable(RuntimeError):
    pass


class SecureCodeLM:
    def __init__(self, settings: Settings, provider: AIProvider | None = None) -> None:
        self.settings = settings
        self.provider = provider or get_ai_provider(settings)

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
        except AIProviderError as exc:
            raise SecureCodeLMUnavailable(str(exc)) from exc
        except Exception as exc:
            raise SecureCodeLMUnavailable("SecureCodeLM provider is unavailable") from exc

    def review_code(
        self,
        language: str,
        source_context: str,
        existing_findings: list[dict[str, object]] | None = None,
        file_name: str | None = None,
    ) -> CodeReviewResponse:
        numbered_redacted = format_numbered_source(source_context, max_chars=12000)
        prompt = code_review_prompt(
            language,
            numbered_redacted,
            existing_findings,
            file_name,
        )
        try:
            raw = self.provider.generate([
                {
                    "role": "system",
                    "content": (
                        "Return only valid JSON. Identify candidate security vulnerabilities "
                        "and review findings without claiming absolute security."
                    ),
                },
                {"role": "user", "content": prompt},
            ], response_format="json")
            return parse_code_review_response(raw)
        except AIResponseValidationError:
            raise
        except AIProviderError as exc:
            raise SecureCodeLMUnavailable(str(exc)) from exc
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
        except AIProviderError as exc:
            raise SecureCodeLMUnavailable(str(exc)) from exc
        except Exception as exc:
            raise SecureCodeLMUnavailable("SecureCodeLM provider is unavailable") from exc
