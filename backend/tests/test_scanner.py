import pytest
from types import SimpleNamespace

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


def test_python_sql_injection_weak_crypto_and_deserialization_patterns() -> None:
    source = (
        'cursor.execute("SELECT * FROM users WHERE name = " + user_input)\n'
        "hashlib.md5(value)\n"
        "pickle.loads(payload)\n"
    )
    findings = _custom_findings("python", source, "dangerous.py")
    assert {item["rule_id"] for item in findings} == {"B608", "B303", "B301"}
    assert [item["line_number"] for item in findings] == [1, 2, 3]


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
    assert result[0]["status"] == "confirmed"


def test_deduplication_keeps_the_highest_reported_severity() -> None:
    first = {
        "rule_id": "custom-rule",
        "vulnerability_type": "Path Traversal",
        "severity": "Medium",
        "file_name": "sample.py",
        "line_number": 3,
        "code_snippet": "open(user_path)",
        "description": "Potential path traversal",
        "scanner_source": "custom",
        "status": "potential",
    }
    duplicate = {**first, "severity": "High", "scanner_source": "semgrep"}
    result = _deduplicate([first, duplicate])
    assert len(result) == 1
    assert result[0]["severity"] == "High"
    assert result[0]["scanner_source"] == "custom+semgrep"


def test_semgrep_preserves_explicit_critical_severity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("backend.app.scanner.scanner_manager.shutil.which", lambda tool: tool)

    def critical_result(*args: object, **kwargs: object) -> SimpleNamespace:
        executable = args[0][0]
        if executable == "semgrep":
            return SimpleNamespace(
                returncode=1,
                stdout='{"results":[{"check_id":"test-rule","extra":{"severity":"CRITICAL","metadata":{},"lines":"dangerous()"},"start":{"line":1}}]}',
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout='{"results":[]}', stderr="")

    monkeypatch.setattr("backend.app.scanner.scanner_manager.subprocess.run", critical_result)
    result = scan_source("dangerous()\n", "python", "source.py", timeout=1)
    assert any(item["severity"] == "Critical" for item in result["findings"])


def test_scanner_reports_malformed_external_output_as_partial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("backend.app.scanner.scanner_manager.shutil.which", lambda tool: tool)

    def malformed_output(*args: object, **kwargs: object) -> SimpleNamespace:
        executable = args[0][0]
        if executable == "semgrep":
            return SimpleNamespace(returncode=0, stdout='{"unexpected":[]}', stderr="")
        return SimpleNamespace(
            returncode=0,
            stdout='{"results":[{"issue_severity":"HIGH","line_number":"invalid"}]}',
            stderr="",
        )

    monkeypatch.setattr("backend.app.scanner.scanner_manager.subprocess.run", malformed_output)
    result = scan_source("password = 'secret-value'\n", "python", "source.py", timeout=1)
    assert result["status"] == "partially_completed"
    assert any("Semgrep returned malformed results" in warning for warning in result["warnings"])
    assert any("invalid line number" in warning for warning in result["warnings"])
    assert result["findings"][0]["rule_id"] == "B105"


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


def test_advanced_secret_scanner_detects_and_masks_exposed_secrets() -> None:
    from backend.app.scanner.scanner_manager import _secret_findings

    source = (
        "google_key = 'AIzaSyTestFakeKey123456789012345'\n"
        "gh_pat = 'ghp_abcdefghijklmnopqrstuvwxyz123456'\n"
        "db = 'postgresql://admin:supersecret@db.example.com/app'\n"
    )
    findings = _secret_findings(source, "secrets.py")
    assert {item["rule_id"] for item in findings} == {"SEC-GOOGLE-001", "SEC-GITHUB-001", "SEC-DBURL-001"}
    assert all("[REDACTED_SECRET]" in item["code_snippet"] for item in findings)
    assert all("supersecret" not in item["code_snippet"] for item in findings)


def test_dependency_scanner_detects_vulnerable_python_and_java_packages() -> None:
    from backend.app.scanner.dependency_scanner import scan_dependencies

    py_result = scan_dependencies("requirements.txt", "flask==2.2.0\npyyaml==5.4.1\nrequests==2.32.3\n")
    assert {item["rule_id"] for item in py_result["findings"]} == {"CVE-2023-30861", "CVE-2020-14343"}
    assert all(item["scanner_source"] == "dependency" for item in py_result["findings"])

    java_result = scan_dependencies(
        "pom.xml",
        "<project><dependencies><dependency>"
        "<groupId>org.apache.logging.log4j</groupId>"
        "<artifactId>log4j-core</artifactId>"
        "<version>2.14.1</version>"
        "</dependency></dependencies></project>",
    )
    assert [item["rule_id"] for item in java_result["findings"]] == ["CVE-2021-44228"]
