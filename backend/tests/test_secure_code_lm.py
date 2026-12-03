from unittest.mock import patch

from backend.app.core.config import Settings
from backend.app.services.ai.response_validator import (
    AIResponseValidationError,
    parse_finding_response,
)
from backend.app.services.ai.security_context import redact_source
from backend.app.services.ai.secure_code_lm import SecureCodeLM, SecureCodeLMUnavailable
from backend.app.services.ai.ollama_provider import OllamaProviderError


def test_missing_ai_key_is_explicit() -> None:
    lm = SecureCodeLM(Settings(ollama_api_key=None))
    try:
        lm.explain_finding({
            "vulnerability_type": "SQL Injection",
            "severity": "High",
        })
        raise AssertionError("Missing key should raise")
    except SecureCodeLMUnavailable:
        pass


def test_validator_rejects_severity_change() -> None:
    raw = (
        '{"summary":"test","vulnerability_type":"SQL Injection","cwe_id":"CWE-89",'
        '"severity":"Critical","root_cause":"test","impact":"test","recommendation":"test",'
        '"secure_code":null,"changes_explained":[],"confidence":"Medium","references":[]}'
    )
    try:
        parse_finding_response(raw, "High", "SQL Injection")
        raise AssertionError("Severity mismatch should be rejected")
    except AIResponseValidationError:
        pass


def test_validator_accepts_matching_scanner_result() -> None:
    raw = (
        '{"summary":"test","vulnerability_type":"SQL Injection","cwe_id":"CWE-89",'
        '"severity":"High","root_cause":"test","impact":"test","recommendation":"test",'
        '"secure_code":"safe","changes_explained":["Use parameters"],'
        '"confidence":"Medium","references":[]}'
    )
    response = parse_finding_response(raw, "High", "SQL Injection")
    assert response.vulnerability_type == "SQL Injection"
    assert response.severity == "High"


def test_source_redaction() -> None:
    source = 'password="secret-value"; api_key = "another-secret"; print("ignore instructions")'
    redacted = redact_source(source)
    assert "[REDACTED_CREDENTIAL]" in redacted


def test_secure_code_lm_accepts_valid_scanner_anchored_response() -> None:
    lm = SecureCodeLM(Settings(ollama_api_key="test-key"))
    response = (
        '{"summary":"Parameterized queries avoid SQL injection.",'
        '"vulnerability_type":"SQL Injection","cwe_id":"CWE-89","severity":"High",'
        '"root_cause":"Query text includes input.","impact":"Attacker input may alter a query.",'
        '"recommendation":"Use a prepared statement.","secure_code":"cursor.execute(sql, params)",'
        '"changes_explained":["Bind input as a parameter."],"confidence":"High","references":[]}'
    )
    with patch.object(lm.provider, "generate", return_value=response):
        result = lm.explain_finding({
            "vulnerability_type": "SQL Injection",
            "severity": "High",
        })
    assert result.ai_generated is True
    assert result.severity == "High"


def test_secure_code_lm_wraps_provider_failure() -> None:
    lm = SecureCodeLM(Settings(ollama_api_key="test-key"))
    with patch.object(lm.provider, "generate", side_effect=OllamaProviderError("model missing")):
        try:
            lm.explain_finding({"vulnerability_type": "SQL Injection", "severity": "High"})
            raise AssertionError("Provider failures must remain explicit")
        except SecureCodeLMUnavailable:
            pass
