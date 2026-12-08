from datetime import datetime
from types import SimpleNamespace

from backend.app.services.ai.rule_based_analysis import build_rule_based_analysis
from backend.app.services.report_pdf import generate_security_report


def _finding(
    severity: str,
    title: str,
    *,
    source: str = "scanner",
    status: str = "open",
    snippet: str | None = None,
    recommendation: object | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        rule_id="CWE-89" if "SQL" in title else "custom-rule",
        vulnerability_type=title,
        severity=severity,
        file_name="src/entrée.py",
        line_number=12,
        code_snippet=snippet,
        description=f"Scanner observed a {title.lower()} pattern near the reported operation.",
        scanner_source=source,
        status=status,
        recommendation=recommendation,
    )


def _scan(findings: list[SimpleNamespace]) -> SimpleNamespace:
    return SimpleNamespace(
        id="actual-shaped-scan",
        filename="2 source files",
        programming_language="python",
        status="partially_completed",
        ai_status="failed",
        risk_score=100,
        lines_of_code=520,
        created_at=datetime(2026, 12, 8, 8, 0),
        completed_at=datetime(2026, 12, 8, 8, 2),
        vulnerabilities=findings,
    )


def test_rule_based_fallbacks_are_vulnerability_specific_and_cautious() -> None:
    command = build_rule_based_analysis(
        {
            "rule_id": "B602",
            "vulnerability_type": "Command Injection",
            "file_name": "run.py",
            "line_number": 8,
            "description": "A shell invocation includes a variable.",
            "status": "open",
        },
        "python",
    )
    path = build_rule_based_analysis(
        {
            "rule_id": "CWE-22",
            "vulnerability_type": "Path Traversal",
            "file_name": "files.py",
            "line_number": 21,
            "description": "A variable reaches a file operation.",
            "status": "potential",
        },
        "python",
    )

    assert "shell" in command["why_vulnerable"].lower()
    assert "shell=False" in command["secure_code"]
    assert "authorized base directory" in path["recommendation"]
    assert "relative_to(base)" in path["secure_code"]
    assert command["attack_scenario"] != path["attack_scenario"]
    assert "does not assert exploitability" in path["confidence_note"]


def test_password_hash_fallback_never_recommends_fast_digest() -> None:
    analysis = build_rule_based_analysis(
        {
            "rule_id": "JAVA-CIPHER-001",
            "vulnerability_type": "Weak Cryptography",
            "file_name": "Passwords.java",
            "line_number": 14,
            "description": "MD5 algorithm is used for hashing passwords.",
            "code_snippet": 'MessageDigest.getInstance("MD5")',
        },
        "java",
    )

    assert "BCryptPasswordEncoder" in analysis["secure_code"]
    assert "SHA-256" not in analysis["secure_code"]
    assert "never use plain SHA-256" in analysis["recommendation"]
    assert analysis["safe_remediation_override"] is True
    assert analysis["cwe_id"] == "CWE-916"
    assert analysis["references"] == ["https://cwe.mitre.org/data/definitions/916.html"]


def test_pdf_builds_without_ai_for_all_severities_and_unicode() -> None:
    severities = ("Critical", "High", "Medium", "Low", "Informational")
    findings = [
        _finding(
            severity,
            title,
            snippet='cursor.execute("SELECT * FROM users WHERE id = " + user_id)',
        )
        for severity, title in zip(
            severities,
            (
                "SQL Injection",
                "Command Injection",
                "Path Traversal",
                "Insecure Randomness",
                "Weak Cryptography",
            ),
            strict=True,
        )
    ]

    pdf = generate_security_report(_scan(findings))

    assert pdf.startswith(b"%PDF-")
    assert pdf.endswith(b"%%EOF\n")
    assert len(pdf) > 10_000


def test_pdf_splits_long_code_and_ai_analysis_across_pages() -> None:
    finding = _finding(
        "Critical",
        "Command Injection",
        snippet="\n".join(f"argument_{index} = {'x' * 170}" for index in range(220)),
        recommendation=SimpleNamespace(
            explanation="A detailed explanation. " * 170,
            impact="Potential command execution if attacker-controlled input reaches this call.",
            secure_recommendation="Use a fixed executable and a strict argument allowlist.",
            corrected_code="\n".join(f"safe_argument_{index} = {'y' * 150}" for index in range(120)),
            analysis_details={
                "root_cause": "The input is concatenated into a shell command. " * 80,
                "why_vulnerable": "Shell parsing can interpret special characters as syntax. " * 60,
                "attack_scenario": "A crafted input may add a command if it reaches this path. " * 60,
                "exploitation_conditions": "Reachability and input control must be confirmed. " * 60,
                "steps_to_fix": ["Use direct execution with argument separation."] * 8,
                "security_best_practices": ["Use a fixed executable."] * 6,
                "references": [],
                "confidence_note": "Potential scenario only; runtime behavior is unverified.",
            },
            ai_generated=True,
        ),
    )

    pdf = generate_security_report(_scan([finding]))

    assert pdf.startswith(b"%PDF-")
    assert pdf.endswith(b"%%EOF\n")
    assert len(pdf) > 20_000
