import json
import re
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


_ADVANCED_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str, str, str, str], ...] = (
    (
        re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
        "SEC-GOOGLE-001",
        "Exposed Credentials",
        "High",
        "A Google API key appears to be hardcoded in source code. Move it to server-side environment variables.",
    ),
    (
        re.compile(r"AKIA[0-9A-Z]{16}"),
        "SEC-AWS-001",
        "Exposed Credentials",
        "Critical",
        "An AWS access key ID appears to be hardcoded in source code. Rotate the key and use IAM roles or env vars.",
    ),
    (
        re.compile(r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
        "SEC-GITHUB-001",
        "Exposed Credentials",
        "Critical",
        "A GitHub personal access token appears to be hardcoded in source code. Revoke and externalize the token.",
    ),
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        "SEC-KEY-001",
        "Exposed Private Key",
        "Critical",
        "A private cryptographic key header appears in source code. Remove private keys from source repositories.",
    ),
    (
        re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?)://[^:\s\"']+:[^@\s\"']+@[^\s\"']+"),
        "SEC-DBURL-001",
        "Exposed Database Credentials",
        "High",
        "A database connection string with embedded credentials appears in source code. Load DATABASE_URL from env vars.",
    ),
    (
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "SEC-JWT-001",
        "Exposed Credentials",
        "High",
        "A hardcoded JSON Web Token (JWT) appears in source code.",
    ),
    (
        re.compile(r"(?:sk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})"),
        "SEC-TOKEN-001",
        "Exposed Credentials",
        "Critical",
        "A live service token appears to be hardcoded in source code. Revoke and store in a secret manager.",
    ),
)


def _mask_secret(line: str, pattern: re.Pattern[str]) -> str:
    return pattern.sub("[REDACTED_SECRET]", line.strip())[:500]


def _secret_findings(source: str, filename: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line_number, line in enumerate(source.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        for pattern, rule_id, vuln_type, severity, description in _ADVANCED_SECRET_PATTERNS:
            if pattern.search(stripped):
                findings.append({
                    "rule_id": rule_id,
                    "vulnerability_type": vuln_type,
                    "severity": severity,
                    "file_name": filename,
                    "line_number": line_number,
                    "code_snippet": _mask_secret(stripped, pattern),
                    "description": description,
                    "scanner_source": "secret-scanner",
                    "status": "confirmed",
                })
    return findings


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
            ("CWE-22", "Path Traversal", "High", "A user-controlled path may reach a file operation without validation."),
            ("B306", "Insecure Temporary File", "Medium", "tempfile.mktemp() may introduce a race condition; use a secure temporary-file API."),
            ("PY-DEBUG-001", "Insecure Configuration", "Medium", "Debug mode appears to be enabled in application configuration."),
            ("PY-TLS-001", "Insecure TLS", "High", "TLS certificate or hostname verification appears to be disabled."),
            ("PY-FILE-001", "Insecure File Permissions", "Medium", "World-writable permissions may expose sensitive files."),
        ]
    elif lowered == "java":
        checks = [
            ("JAVA-SQL-001", "SQL Injection", "High", "SQL text appears to be concatenated with variables."),
            ("JAVA-XSS-001", "Cross-Site Scripting", "High", "Potentially untrusted output may be written without encoding."),
            ("JAVA-SECRET-001", "Hardcoded Credentials", "Medium", "A credential appears to be stored in source code."),
            ("JAVA-CIPHER-001", "Weak Cryptography", "High", "A weak or obsolete cryptographic primitive is used."),
            ("JAVA-RANDOM-001", "Insecure Randomness", "Medium", "java.util.Random may be predictable when used for security-sensitive values."),
            ("JAVA-CMD-001", "Command Injection", "High", "A command is built from potentially untrusted input."),
            ("JAVA-DESER-001", "Insecure Deserialization", "Critical", "Java native deserialization can instantiate attacker-controlled object graphs."),
            ("CWE-22", "Path Traversal", "High", "A user-controlled path may reach a file operation without validation."),
            ("JAVA-TLS-001", "Insecure TLS", "High", "TLS hostname or certificate validation may be bypassed."),
            ("JAVA-LOG-001", "Sensitive Information Exposure", "Medium", "Sensitive credentials appear to be written to standard output."),
            ("JAVA-FILE-001", "Insecure File Permissions", "Medium", "World-writable file permissions may expose sensitive files."),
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
            if re.search(
                r"\b(?:password|passwd|secret|api[_-]?key|token)\b\s*=\s*(['\"])[^'\"]{4,}\1",
                lowered_line,
            ):
                matches.append(checks[2])
            if "random." in lowered_line and "secrets." not in lowered_line:
                matches.append(checks[3])
            if "md5" in lowered_line or "sha1" in lowered_line:
                matches.append(checks[4])
            if (
                "pickle.loads(" in lowered_line
                or ("yaml.load(" in lowered_line and "safeloader" not in lowered_line)
            ):
                matches.append(checks[5])
            if (
                ("open(" in lowered_line or "os.path.join(" in lowered_line)
                and any(token in lowered_line for token in ("request.", "input(", "user_input", "user_file"))
            ):
                matches.append(checks[6])
            if "tempfile.mktemp(" in lowered_line:
                matches.append(checks[7])
            if re.search(r"\bdebug\s*=\s*true\b", lowered_line) and ("app.run(" in lowered_line or "debug = true" in lowered_line):
                matches.append(checks[8])
            if "ssl._create_unverified_context(" in lowered_line or "cert_none" in lowered_line:
                matches.append(checks[9])
            if "os.chmod(" in lowered_line and re.search(r"(?:0o)?777\b", lowered_line):
                matches.append(checks[10])
        else:
            lowered_line = stripped.lower()
            if ("executequery(" in lowered_line or "execute(" in lowered_line or "createstatement(" in lowered_line) and "+" in stripped:
                matches.append(checks[0])
            if ("getwriter().write(" in lowered_line or "print(" in lowered_line) and ("request." in lowered_line or "param" in lowered_line):
                matches.append(checks[1])
            if re.search(
                r"\b(?:password|secret|api[_-]?key|token)\b\s*=\s*\"[^\"\r\n]{4,}\"",
                lowered_line,
            ):
                matches.append(checks[2])
            if any(name in lowered_line for name in ("md5", "sha1", "des/", '"des"', '"rc2"', '"rc4"')):
                matches.append(checks[3])
            if "new random(" in lowered_line:
                matches.append(checks[4])
            if (
                "runtime.getruntime().exec(" in lowered_line
                and any(token in lowered_line for token in ("request.", "getparameter(", "input", "+"))
            ):
                matches.append(checks[5])
            if "objectinputstream" in lowered_line and "readobject(" in lowered_line:
                matches.append(checks[6])
            if (
                ("new file(" in lowered_line or "paths.get(" in lowered_line)
                and any(token in lowered_line for token in ("getparameter(", "request.", "userinput", "+"))
            ):
                matches.append(checks[7])
            if "trustall" in lowered_line or ("hostnameverifier" in lowered_line and "return true" in lowered_line):
                matches.append(checks[8])
            if (
                any(token in lowered_line for token in ("system.out.print", "logger.", "log."))
                and any(token in lowered_line for token in ("password", "secret", "token", "api_key"))
            ):
                matches.append(checks[9])
            if (
                "setposixfilepermissions(" in lowered_line
                and "others_write" in lowered_line
            ):
                matches.append(checks[10])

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
    unique: list[dict[str, Any]] = []
    positions: dict[tuple[str, str, int], dict[str, Any]] = {}
    severity_rank = {
        "informational": 0,
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }
    for finding in findings:
        key = (
            str(finding["vulnerability_type"]).lower(),
            finding["file_name"],
            finding["line_number"],
        )
        existing = positions.get(key)
        if existing is not None:
            sources = {part.strip() for part in existing["scanner_source"].split("+")}
            sources.update(part.strip() for part in finding["scanner_source"].split("+"))
            existing["scanner_source"] = "+".join(sorted(sources))
            if severity_rank.get(str(finding["severity"]).lower(), 0) > severity_rank.get(
                str(existing["severity"]).lower(), 0
            ):
                existing["severity"] = finding["severity"]
            if finding.get("status") == "confirmed":
                existing["status"] = "confirmed"
            continue
        positions[key] = finding
        unique.append(finding)
    return unique


def scan_source(source: str, language: str, filename: str, timeout: int = 120) -> dict[str, Any]:
    language = language.lower()
    filename = str(filename).replace("\\", "/").rsplit("/", 1)[-1]
    if not filename or filename in {".", ".."}:
        extension = "py" if language == "python" else "java"
        filename = f"source.{extension}"
    findings: list[dict[str, Any]] = []
    warnings: list[str] = []

    findings.extend(_custom_findings(language, source, filename))
    findings.extend(_secret_findings(source, filename))

    with tempfile.TemporaryDirectory(prefix="sca-") as temp_dir:
        path = Path(temp_dir) / filename
        path.write_text(source, encoding="utf-8")

        semgrep = shutil.which("semgrep")
        if semgrep:
            try:
                command = [semgrep, "scan", "--json", "--quiet", "--config", "auto", str(path)]
                result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
                payload = json.loads(result.stdout or "{}")
                if result.returncode not in (0, 1):
                    warnings.append("Semgrep failed to complete; custom checks and available results were preserved.")
                results = payload.get("results") if isinstance(payload, dict) else None
                if not isinstance(results, list):
                    warnings.append("Semgrep returned malformed results; custom findings were preserved.")
                    results = []
                severity_map = {
                    "CRITICAL": "Critical",
                    "HIGH": "High",
                    "ERROR": "High",
                    "MEDIUM": "Medium",
                    "WARNING": "Medium",
                    "LOW": "Low",
                    "INFO": "Low",
                }
                for item in results:
                    if not isinstance(item, dict):
                        warnings.append("Semgrep returned a malformed finding; valid findings were preserved.")
                        continue
                    extra = item.get("extra", {})
                    if not isinstance(extra, dict):
                        warnings.append("Semgrep returned a malformed finding; valid findings were preserved.")
                        continue
                    try:
                        line_number = int(item.get("start", {}).get("line", 1))
                    except (AttributeError, TypeError, ValueError):
                        warnings.append("Semgrep returned a finding with an invalid line number.")
                        continue
                    metadata = extra.get("metadata")
                    if not isinstance(metadata, dict):
                        metadata = {}
                    severity = extra.get("severity")
                    finding_lines = extra.get("lines")
                    findings.append({
                        "rule_id": str(item.get("check_id") or "semgrep-unknown"),
                        "vulnerability_type": str(metadata.get("category") or "Potential Vulnerability"),
                        "severity": severity_map.get(
                            severity.upper() if isinstance(severity, str) else "",
                            "Medium",
                        ),
                        "file_name": filename,
                        "line_number": line_number,
                        "code_snippet": finding_lines[:500] if isinstance(finding_lines, str) else "",
                        "description": str(extra.get("message") or "Semgrep identified a potential issue."),
                        "scanner_source": "semgrep",
                        "status": "potential",
                    })
            except subprocess.TimeoutExpired:
                warnings.append("Semgrep timed out; custom findings were preserved.")
            except OSError:
                warnings.append("Semgrep could not be started; custom findings were preserved.")
            except json.JSONDecodeError:
                warnings.append("Semgrep returned invalid JSON; custom findings were preserved.")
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
                    results = payload.get("results") if isinstance(payload, dict) else None
                    if not isinstance(results, list):
                        warnings.append("Bandit returned malformed results; custom findings were preserved.")
                        results = []
                    if result.returncode not in (0, 1):
                        warnings.append("Bandit failed to complete; custom findings and available results were preserved.")
                    for item in results:
                        if not isinstance(item, dict):
                            warnings.append("Bandit returned a malformed finding; valid findings were preserved.")
                            continue
                        try:
                            line_number = int(item.get("line_number", 1))
                        except (TypeError, ValueError):
                            warnings.append("Bandit returned a finding with an invalid line number.")
                            continue
                        findings.append({
                            "rule_id": item.get("test_id", "bandit-unknown"),
                            "vulnerability_type": str(item.get("issue_text") or "Potential Vulnerability"),
                            "severity": severity_map.get(
                                str(item.get("issue_severity") or "MEDIUM").upper(),
                                "Medium",
                            ),
                            "file_name": filename,
                            "line_number": line_number,
                            "code_snippet": str(item.get("code") or "")[:500],
                            "description": str(item.get("issue_text") or "Bandit identified a potential issue."),
                            "scanner_source": "bandit",
                            "status": "confirmed",
                        })
                except subprocess.TimeoutExpired:
                    warnings.append("Bandit timed out; custom findings were preserved.")
                except OSError:
                    warnings.append("Bandit could not be started; custom findings were preserved.")
                except json.JSONDecodeError:
                    warnings.append("Bandit returned invalid JSON; custom findings were preserved.")
            else:
                warnings.append("Bandit is not installed; only custom rules were used.")

    return {
        "findings": _deduplicate(findings),
        "warnings": warnings,
        "status": "completed" if not warnings else "partially_completed",
    }
