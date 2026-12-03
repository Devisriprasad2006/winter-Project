import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any


CUSTOM_PATTERNS = {
    "python": [
        ("B608", "SQL Injection", "High", "py-sql-concat", "SQL query text appears to be built from source variables."),
        ("B602", "Command Injection", "High", "py-shell-true", "Shell command execution may accept untrusted input."),
        ("B105", "Hardcoded Credentials", "Medium", "py-hardcoded-secret", "A credential appears to be assigned a literal value."),
        ("B311", "Insecure Randomness", "Medium", "py-insecure-random", "A predictable random generator is used."),
        ("B303", "Weak Cryptography", "High", "py-weak-hash", "A weak cryptographic algorithm is used."),
        ("B301", "Insecure Deserialization", "Critical", "py-pickle", "Unsafe deserialization can execute attacker-controlled data."),
    ],
    "java": [
        ("JAVA-SQL-001", "SQL Injection", "High", "java-sql-concat", "SQL text appears to be concatenated with variables."),
        ("JAVA-XSS-001", "Cross-Site Scripting", "High", "java-xss-output", "Potentially untrusted output may be written without encoding."),
        ("JAVA-SECRET-001", "Hardcoded Credentials", "Medium", "java-hardcoded-secret", "A credential appears to be stored in source code."),
        ("JAVA-CIPHER-001", "Weak Cryptography", "High", "java-weak-cipher", "A weak or obsolete cryptographic primitive is used."),
    ],
}


def _snippet(lines: list[str], line_number: int) -> str:
    if line_number < 1 or line_number > len(lines):
        return ""
    return lines[line_number - 1].strip()[:500]


def _custom_findings(language: str, source: str, filename: str) -> list[dict[str, Any]]:
    lines = source.splitlines()
    findings: list[dict[str, Any]] = []
    lowered = language.lower()

    if lowered == "python":
        checks = [
            ("B608", "SQL Injection", "High", "SQL query text appears to be built from source variables."),
            ("B602", "Command Injection", "High", "Shell command execution may accept untrusted input."),
            ("B105", "Hardcoded Credentials", "Medium", "A credential appears to be assigned a literal value."),
            ("B311", "Insecure Randomness", "Medium", "A predictable random generator is used."),
            ("B303", "Weak Cryptography", "High", "A weak cryptographic algorithm is used."),
            ("B301", "Insecure Deserialization", "Critical", "Unsafe deserialization can execute attacker-controlled data."),
        ]
    elif lowered == "java":
        checks = [
            ("JAVA-SQL-001", "SQL Injection", "High", "SQL text appears to be concatenated with variables."),
            ("JAVA-XSS-001", "Cross-Site Scripting", "High", "Potentially untrusted output may be written without encoding."),
            ("JAVA-SECRET-001", "Hardcoded Credentials", "Medium", "A credential appears to be stored in source code."),
            ("JAVA-CIPHER-001", "Weak Cryptography", "High", "A weak or obsolete cryptographic primitive is used."),
        ]
    else:
        return findings

    for line_number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        matches: list[tuple[str, str, str, str]] = []
        if lowered == "python":
            if "execute(" in stripped and ("+" in stripped or 'f"' in stripped or "f'" in stripped):
                matches.append(checks[0])
            if "os.system(" in stripped or ("subprocess." in stripped and "shell=True" in stripped):
                matches.append(checks[1])
            lowered_line = stripped.lower()
            if any(name in lowered_line for name in ("password=", "secret=", "api_key=", "token=")) and "=" in lowered_line:
                matches.append(checks[2])
            if "random." in lowered_line and "secrets." not in lowered_line:
                matches.append(checks[3])
            if "md5" in lowered_line or "sha1" in lowered_line:
                matches.append(checks[4])
            if "pickle.loads(" in stripped:
                matches.append(checks[5])
        else:
            lowered_line = stripped.lower()
            if ("executequery(" in lowered_line or "execute(" in lowered_line or "createstatement(" in lowered_line) and "+" in stripped:
                matches.append(checks[0])
            if ("getwriter().write(" in lowered_line or "print(" in lowered_line) and ("request." in lowered_line or "param" in lowered_line):
                matches.append(checks[1])
            if any(name in lowered_line for name in ("password", "secret", "apikey", "token")) and "=" in stripped and '"' in stripped:
                matches.append(checks[2])
            if any(name in lowered_line for name in ("md5", "sha1", "des/", '"des"', '"rc2"', '"rc4"')):
                matches.append(checks[3])

        for rule_id, vulnerability_type, severity, description in matches:
                findings.append({
                    "rule_id": rule_id,
                    "vulnerability_type": vulnerability_type,
                    "severity": severity,
                    "file_name": filename,
                    "line_number": line_number,
                    "code_snippet": _snippet(lines, line_number),
                    "description": description,
                    "scanner_source": "custom",
                    "status": "potential",
                })
    return findings


def _deduplicate(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, int]] = set()
    unique: list[dict[str, Any]] = []
    for finding in findings:
        key = (
            str(finding["vulnerability_type"]).lower(),
            finding["file_name"],
            finding["line_number"],
        )
        if key in seen:
            existing = next(
                (item for item in unique
                 if (str(item["vulnerability_type"]).lower(), item["file_name"], item["line_number"]) == key),
                None,
            )
            if existing is not None:
                sources = {part.strip() for part in existing["scanner_source"].split("+")}
                sources.add(finding["scanner_source"])
                existing["scanner_source"] = "+".join(sorted(sources))
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def scan_source(source: str, language: str, filename: str, timeout: int = 120) -> dict[str, Any]:
    language = language.lower()
    suffix = ".py" if language == "python" else ".java" if language == "java" else ".txt"
    findings: list[dict[str, Any]] = []
    warnings: list[str] = []

    findings.extend(_custom_findings(language, source, filename))

    with tempfile.TemporaryDirectory(prefix="sca-") as temp_dir:
        path = Path(temp_dir) / filename
        path.write_text(source, encoding="utf-8")

        semgrep = shutil.which("semgrep")
        if semgrep:
            try:
                command = [semgrep, "scan", "--json", "--quiet", "--config", "auto", str(path)]
                result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
                if result.returncode in (0, 1):
                    payload = json.loads(result.stdout or "{}")
                    for item in payload.get("results", []):
                        extra = item.get("extra", {})
                        severity_map = {"ERROR": "High", "WARNING": "Medium", "INFO": "Low"}
                        findings.append({
                            "rule_id": item.get("check_id", "semgrep-unknown"),
                            "vulnerability_type": extra.get("metadata", {}).get("category", "Potential Vulnerability"),
                            "severity": severity_map.get(extra.get("severity", "").upper(), "Medium"),
                            "file_name": filename,
                            "line_number": int(item.get("start", {}).get("line", 1)),
                            "code_snippet": item.get("extra", {}).get("lines", "")[:500],
                            "description": extra.get("message", "Semgrep identified a potential issue."),
                            "scanner_source": "semgrep",
                            "status": "potential",
                        })
                else:
                    warnings.append("Semgrep failed to complete; custom checks and available results were preserved.")
            except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError):
                warnings.append("Semgrep timed out or could not be started.")
        else:
            warnings.append("Semgrep is not installed; only custom rules were used.")

        if language == "python":
            bandit = shutil.which("bandit")
            if bandit:
                try:
                    result = subprocess.run(
                        [bandit, "-f", "json", "-q", str(path)],
                        capture_output=True,
                        text=True,
                        timeout=timeout,
                        check=False,
                    )
                    payload = json.loads(result.stdout or "{}")
                    severity_map = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "UNDEFINED": "Informational"}
                    for item in payload.get("results", []):
                        findings.append({
                            "rule_id": item.get("test_id", "bandit-unknown"),
                            "vulnerability_type": item.get("issue_text", "Potential Vulnerability"),
                            "severity": severity_map.get(str(item.get("issue_severity", "MEDIUM")).upper(), "Medium"),
                            "file_name": filename,
                            "line_number": int(item.get("line_number", 1)),
                            "code_snippet": item.get("code", "")[:500],
                            "description": item.get("issue_text", "Bandit identified a potential issue."),
                            "scanner_source": "bandit",
                            "status": "confirmed",
                        })
                except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError):
                    warnings.append("Bandit timed out or could not be started.")
            else:
                warnings.append("Bandit is not installed; only custom rules were used.")

    return {
        "findings": _deduplicate(findings),
        "warnings": warnings,
        "status": "completed" if not warnings else "partially_completed",
    }
