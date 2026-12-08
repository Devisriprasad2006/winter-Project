from unittest.mock import patch

from backend.app.core.config import Settings
from backend.app.services.ai.gemini_provider import GeminiProvider
from backend.app.services.ai.response_validator import (
    AIResponseValidationError,
    parse_code_review_response,
    parse_finding_response,
    parse_summary_response,
)
from backend.app.services.ai.prompt_templates import finding_explanation_prompt
from backend.app.services.ai.security_context import (
    extract_code_context,
    format_numbered_source,
    redact_source,
)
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


def test_finding_prompt_includes_context_and_structured_analysis_requirements() -> None:
    prompt = finding_explanation_prompt(
        {
            "language": "java",
            "vulnerability_type": "Command Injection",
            "rule_id": "JAVA-CMD-001",
            "severity": "High",
            "file_name": "Runner.java",
            "line_number": 19,
            "status": "open",
            "description": "A command is built from potentially untrusted input.",
        },
        "L19: Runtime.getRuntime().exec(command);",
    )

    assert '"language": "java"' in prompt
    assert '"line_number": 19' in prompt
    assert '"attack_scenario"' in prompt
    assert '"steps_to_fix"' in prompt
    assert "Do not invent additional findings" in prompt


def test_secure_code_lm_wraps_provider_failure() -> None:
    lm = SecureCodeLM(Settings(ollama_api_key="test-key"))
    with patch.object(lm.provider, "generate", side_effect=OllamaProviderError("model missing")):
        try:
            lm.explain_finding({"vulnerability_type": "SQL Injection", "severity": "High"})
            raise AssertionError("Provider failures must remain explicit")
        except SecureCodeLMUnavailable:
            pass


def test_secure_code_lm_uses_gemini_provider_for_vulnerability_analysis() -> None:
    lm = SecureCodeLM(Settings(llm_provider="gemini", gemini_api_key="test-gemini-key"))
    assert isinstance(lm.provider, GeminiProvider)
    review_json = (
        '```json\n'
        '{"summary":"Potential SSRF and command execution risks detected.",'
        '"candidates":[{"vulnerability_type":"Server-Side Request Forgery","cwe_id":"CWE-918",'
        '"rule_id":"LLM-SSRF-001","severity":"high","line_number":3,'
        '"code_snippet":"requests.get(url)",'
        '"description":"User-supplied URL is fetched without allowlist validation.",'
        '"recommendation":"Validate scheme and restrict destination host against an allowlist.",'
        '"secure_code":"fetch_allowlisted_url(url)","confidence":"high"}]}\n'
        '```'
    )
    with patch.object(lm.provider, "generate", return_value=review_json) as generate:
        review = lm.review_code(
            "python",
            "import requests\ndef fetch(url):\n    return requests.get(url)\n",
            file_name="fetcher.py",
        )
    assert review.ai_generated is True
    assert len(review.candidates) == 1
    assert review.candidates[0].vulnerability_type == "Server-Side Request Forgery"
    assert review.candidates[0].severity == "High"
    assert review.candidates[0].confidence == "High"
    assert review.candidates[0].line_number == 3
    review_prompt = generate.call_args.args[0][1]["content"]
    assert 'File: "fetcher.py"' in review_prompt
    assert '"attack_scenario"' in review_prompt
    assert '"steps_to_fix"' in review_prompt


def test_validator_rejects_malformed_review_and_summary() -> None:
    try:
        parse_code_review_response('{"summary":""}')
        raise AssertionError("Empty summary should fail")
    except AIResponseValidationError:
        pass

    try:
        parse_summary_response("not-json")
        raise AssertionError("Invalid JSON should fail")
    except AIResponseValidationError:
        pass


def test_context_extraction_numbered_lines_and_google_key_redaction() -> None:
    source = (
        "line1 = 'a'\n"
        "google_key = 'AIzaSyDummyGoogleKey1234567890'\n"
        "cursor.execute('SELECT * FROM users WHERE id = ' + user_id)\n"
        "line4 = 'b'\n"
    )
    context = extract_code_context(source, line_number=3, radius=1)
    assert "L2:" in context
    assert "L3: cursor.execute" in context
    assert "AIzaSyDummyGoogleKey1234567890" not in context
    assert "[REDACTED_CREDENTIAL]" in context

    numbered = format_numbered_source(source)
    assert numbered.startswith("L1: ")
    assert "L4: line4" in numbered
