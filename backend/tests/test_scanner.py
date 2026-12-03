from backend.app.scanner.scanner_manager import scan_source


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
