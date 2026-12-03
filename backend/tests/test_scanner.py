import pytest

from backend.app.scanner.scanner_manager import (
    _custom_findings,
    _deduplicate,
    scan_source,
)


def test_python_custom_scanner_detects_known_patterns() -> None:
    source = "import os\nos.system('ping ' + input())\npassword='secret-123'\n"
    result = scan_source(source, "python", "vulnerable.py", timeout=10)
    types = {finding["vulnerability_type"] for finding in result["findings"]}
    assert "SQL Injection" not in types
    assert "Command Injection" in types
    assert "Hardcoded Credentials" in types
    assert all(finding["line_number"] >= 1 for finding in result["findings"])


def test_java_custom_scanner_detects_sql_and_secret_patterns() -> None:
    source = 'String password = "hardcoded";\nString q = "SELECT * FROM users";\nStatement s = connection.createStatement();\nexecuteQuery(q + password);\n'
    result = scan_source(source, "java", "Vulnerable.java", timeout=10)
    types = {finding["vulnerability_type"] for finding in result["findings"]}
    assert "Hardcoded Credentials" in types


@pytest.mark.parametrize(
    ("source", "expected_rule"),
    [
        ('open(request.args["file"])\n', "CWE-22"),
        ("tempfile.mktemp()\n", "B306"),
        ("app.run(debug=True)\n", "PY-DEBUG-001"),
        ("ssl._create_unverified_context()\n", "PY-TLS-001"),
        ("os.chmod(path, 0o777)\n", "PY-FILE-001"),
        ("yaml.load(payload)\n", "B301"),
    ],
)
def test_python_additional_custom_rules(source: str, expected_rule: str) -> None:
    findings = _custom_findings("python", source, "sample.py")
    assert any(finding["rule_id"] == expected_rule and finding["line_number"] == 1 for finding in findings)


@pytest.mark.parametrize(
    ("source", "expected_rule"),
    [
        ("Random random = new Random();\n", "JAVA-RANDOM-001"),
        ('Runtime.getRuntime().exec("cmd " + request.getParameter("x"));\n', "JAVA-CMD-001"),
        ("input.readObject(); // ObjectInputStream\n", "JAVA-DESER-001"),
        ('new File(request.getParameter("path"));\n', "CWE-22"),
        ("TrustAllCertificates trust = new TrustAllCertificates();\n", "JAVA-TLS-001"),
        ("System.out.println(password);\n", "JAVA-LOG-001"),
        ("Files.setPosixFilePermissions(path, EnumSet.of(OTHERS_WRITE));\n", "JAVA-FILE-001"),
    ],
)
def test_java_additional_custom_rules(source: str, expected_rule: str) -> None:
    findings = _custom_findings("java", source, "Sample.java")
    assert any(finding["rule_id"] == expected_rule and finding["line_number"] == 1 for finding in findings)


def test_deduplication_merges_scanner_provenance() -> None:
    finding = {
        "rule_id": "custom-rule",
        "vulnerability_type": "Path Traversal",
        "severity": "High",
        "file_name": "sample.py",
        "line_number": 3,
        "code_snippet": "open(user_path)",
        "description": "Potential path traversal",
        "scanner_source": "custom",
        "status": "potential",
    }
    duplicate = {**finding, "rule_id": "B303", "scanner_source": "bandit", "status": "confirmed"}
    result = _deduplicate([finding, duplicate])
    assert len(result) == 1
    assert result[0]["scanner_source"] == "bandit+custom"


def test_python_secret_rule_avoids_nonliteral_assignments() -> None:
    findings = _custom_findings(
        "python",
        "password = get_password()\nsecret = None\npassword = 'literal-secret'\n",
        "sample.py",
    )
    assert [(item["line_number"], item["rule_id"]) for item in findings] == [(3, "B105")]


def test_missing_external_scanners_are_reported_as_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("backend.app.scanner.scanner_manager.shutil.which", lambda _: None)
    result = scan_source("value = 1\n", "python", "clean.py", timeout=1)
    assert result["status"] == "partially_completed"
    assert result["findings"] == []
    assert any("Semgrep is not installed" in warning for warning in result["warnings"])
    assert any("Bandit is not installed" in warning for warning in result["warnings"])
