from __future__ import annotations

import re
from typing import Any


_CWE_BY_TYPE = {
    "command injection": ("CWE-78", "https://cwe.mitre.org/data/definitions/78.html"),
    "cross-site scripting": ("CWE-79", "https://cwe.mitre.org/data/definitions/79.html"),
    "sql injection": ("CWE-89", "https://cwe.mitre.org/data/definitions/89.html"),
    "path traversal": ("CWE-22", "https://cwe.mitre.org/data/definitions/22.html"),
    "insecure deserialization": ("CWE-502", "https://cwe.mitre.org/data/definitions/502.html"),
    "insecure randomness": ("CWE-330", "https://cwe.mitre.org/data/definitions/330.html"),
    "weak cryptography": ("CWE-327", "https://cwe.mitre.org/data/definitions/327.html"),
    "hardcoded credentials": ("CWE-798", "https://cwe.mitre.org/data/definitions/798.html"),
    "exposed credentials": ("CWE-798", "https://cwe.mitre.org/data/definitions/798.html"),
    "insecure temporary file": ("CWE-377", "https://cwe.mitre.org/data/definitions/377.html"),
    "insecure tls": ("CWE-295", "https://cwe.mitre.org/data/definitions/295.html"),
    "sensitive information exposure": ("CWE-532", "https://cwe.mitre.org/data/definitions/532.html"),
}


def _match_type(value: str, *terms: str) -> bool:
    lowered = value.lower()
    return any(term in lowered for term in terms)


def build_rule_based_analysis(
    finding: dict[str, Any],
    language: str,
    source_context: str = "",
) -> dict[str, Any]:
    """Build cautious, finding-specific analysis when an AI response is unavailable."""
    vulnerability_type = str(finding.get("vulnerability_type") or "Security finding")
    description = str(finding.get("description") or "The scanner reported a security concern.")
    rule_id = str(finding.get("rule_id") or "")
    filename = str(finding.get("file_name") or "the affected file")
    line_number = finding.get("line_number")
    location = f"{filename}:{line_number}" if line_number is not None else filename
    finding_code = str(finding.get("code_snippet") or source_context)
    code = " ".join(finding_code.split()).lower()
    language = language.lower()
    status = str(finding.get("status") or "").lower()
    is_potential = status == "potential" or str(finding.get("scanner_source") or "").lower() == "llm"

    cwe_id = next(
        (identifier for name, (identifier, _) in _CWE_BY_TYPE.items() if name in vulnerability_type.lower()),
        None,
    )
    if not cwe_id and re.fullmatch(r"CWE-\d{1,5}", rule_id, re.IGNORECASE):
        cwe_id = rule_id.upper()
    references = [
        url
        for name, (_, url) in _CWE_BY_TYPE.items()
        if name in vulnerability_type.lower()
    ][:1]

    safe_remediation_override = False
    if _match_type(vulnerability_type, "sql injection"):
        safe_remediation_override = True
        root_cause = (
            "The scanner reports that query text may be assembled with variable data. "
            "The exact data flow and whether the value is attacker-controlled must be confirmed at the reported location."
        )
        why_vulnerable = "SQL syntax and data are not reliably separated when untrusted values are interpolated into query text."
        scenario = "If an attacker can influence the interpolated value, crafted input could change the query's predicates or operations."
        conditions = "The query must execute, and an attacker must be able to influence a value incorporated as SQL syntax."
        steps = [
            "Replace string concatenation or interpolation with the database driver's parameterized-query API.",
            "Bind each external value as a parameter; do not attempt to secure the query by escaping input manually.",
            "Restrict the database account to the minimum required tables and operations.",
            "Add tests using quotes and SQL metacharacters and verify they remain data rather than query syntax.",
        ]
        if language == "python":
            recommendation = "Use the database driver's bound parameters; for SQLite, pass values separately to execute()."
            secure_code = 'cursor.execute("SELECT * FROM records WHERE id = ?", (record_id,))'
        else:
            recommendation = "Use PreparedStatement placeholders and bind values instead of concatenating them into SQL."
            secure_code = (
                'PreparedStatement statement = connection.prepareStatement('
                '"SELECT * FROM records WHERE id = ?");\n'
                "statement.setString(1, recordId);"
            )
        practices = [
            "Keep query structure static and bind all data values.",
            "Use least-privilege database credentials.",
        ]
    elif _match_type(vulnerability_type, "command injection"):
        safe_remediation_override = True
        root_cause = (
            "The scanner reports a command execution pattern that may use variable input. "
            "Review the call and its data sources to verify which values can be influenced externally."
        )
        why_vulnerable = "Passing attacker-influenced text through a shell can cause metacharacters to be interpreted as additional commands."
        scenario = "If untrusted input reaches a shell command, a crafted value could alter the intended command or add operations."
        conditions = "The command path must be reachable and an attacker must control or influence an argument interpreted by a shell."
        steps = [
            "Avoid shell execution; call a fixed executable directly with a separate argument list.",
            "Allowlist valid argument values and reject values outside the expected format.",
            "Use a fixed executable path and do not let request data choose the executable.",
            "Run with minimal operating-system privileges and add tests for shell metacharacters.",
        ]
        if language == "python":
            recommendation = "Use subprocess.run with a fixed executable, an argument list, shell=False, and strict input allowlisting."
            secure_code = (
                'subprocess.run(\n'
                '    ["/usr/bin/known-tool", validated_argument],\n'
                "    check=True,\n"
                "    shell=False,\n"
                ")"
            )
        else:
            recommendation = "Use ProcessBuilder with a fixed executable and separate allowlisted arguments; do not invoke a shell."
            secure_code = (
                'new ProcessBuilder("/usr/bin/known-tool", validatedArgument)\n'
                "    .start();"
            )
        practices = [
            "Keep executable selection server-controlled.",
            "Treat allowlisting as defense in depth, not a substitute for avoiding a shell.",
        ]
    elif _match_type(vulnerability_type, "path traversal"):
        safe_remediation_override = True
        root_cause = (
            "The scanner reports that a path influenced by variable input may reach a file operation. "
            "Confirm how the path is constructed and whether normalization and containment checks occur."
        )
        why_vulnerable = "A path containing traversal segments or symlink targets can resolve outside the intended storage directory."
        scenario = "If a caller can choose part of the path, traversal sequences may target files outside the authorized directory."
        conditions = "The file operation must accept an attacker-influenced path and the target must be accessible to the application."
        steps = [
            "Resolve the configured storage root to an absolute canonical path.",
            "Resolve the candidate path against that root and reject it unless it remains beneath the root.",
            "Perform the file operation only on the validated resolved path; account for symlink behavior and access permissions.",
            "Test traversal segments, absolute paths, platform-specific separators, and symlink cases.",
        ]
        if language == "python":
            recommendation = "Resolve the candidate against the authorized base directory and reject paths outside it before file access."
            secure_code = (
                "base = Path(storage_root).resolve()\n"
                "target = (base / user_path).resolve()\n"
                "try:\n"
                "    target.relative_to(base)\n"
                "except ValueError:\n"
                '    raise ValueError("Path is outside the authorized directory")\n'
                "# Use target only after this containment check."
            )
        else:
            recommendation = "Resolve the candidate and any symlinks to a canonical path, then verify containment before reading the existing target."
            secure_code = (
                "Path base = storageRoot.toRealPath();\n"
                "Path target = base.resolve(userPath).normalize().toRealPath();\n"
                "if (!target.startsWith(base)) {\n"
                '    throw new SecurityException("Path is outside the authorized directory");\n'
                "}\n"
                "return Files.readAllBytes(target);"
            )
        practices = [
            "Use server-assigned filenames where possible.",
            "Apply least-privilege filesystem permissions and validate symlink behavior.",
        ]
    elif _match_type(vulnerability_type, "insecure randomness") or (
        language == "java" and "new random(" in code
    ):
        safe_remediation_override = True
        root_cause = (
            "The scanner reports use of a predictable pseudo-random generator. "
            "That is unsuitable when generated values protect authentication, authorization, or secrets."
        )
        why_vulnerable = "Predictable generator state can make security-sensitive values guessable."
        scenario = "If generated values are used as tokens or secrets, an observer may predict future values and attempt unauthorized use."
        conditions = "The generated value must be security-sensitive and an attacker must obtain enough information to predict or guess it."
        steps = [
            "Replace the general-purpose pseudo-random generator with a cryptographically secure generator.",
            "Use the platform's secure API directly for tokens, keys, nonces, and reset codes.",
            "Keep generated values sufficiently long and avoid exposing them in logs or URLs where possible.",
            "Add tests that exercise the secure API path without relying on deterministic output.",
        ]
        if language == "java":
            recommendation = "Use java.security.SecureRandom for security-sensitive values."
            secure_code = (
                "SecureRandom secureRandom = new SecureRandom();\n"
                "byte[] tokenBytes = new byte[32];\n"
                "secureRandom.nextBytes(tokenBytes);"
            )
        else:
            recommendation = "Use Python's secrets module for security-sensitive tokens and random values."
            secure_code = "token = secrets.token_urlsafe(32)"
        practices = [
            "Use cryptographic randomness only for security-sensitive values.",
            "Do not use a general-purpose random generator for authentication or authorization tokens.",
        ]
    elif _match_type(vulnerability_type, "hardcoded credential", "exposed credential", "private key"):
        safe_remediation_override = True
        root_cause = (
            "The scanner reports credential-like material in source code. "
            "Treat any real credential committed to source as exposed, even if the repository is private."
        )
        why_vulnerable = "Source history, build artifacts, logs, or copied code can disclose embedded credentials to unauthorized parties."
        scenario = "A person with repository or artifact access could reuse a valid exposed credential against the associated service."
        conditions = "The value must be genuine and still authorized by the service; revoke it regardless if its validity is uncertain."
        steps = [
            "Revoke or rotate the exposed credential immediately and review service audit logs for misuse.",
            "Load replacement secrets from a managed secret store or protected runtime configuration.",
            "Remove the secret from active source and address repository history and build artifacts under incident procedures.",
            "Add secret scanning and least-privilege scopes to the credential lifecycle.",
        ]
        if language == "java":
            recommendation = "Read the rotated credential from protected runtime configuration or a secret manager."
            secure_code = 'String serviceKey = System.getenv("SERVICE_API_KEY");'
        else:
            recommendation = "Read the rotated credential from protected runtime configuration or a secret manager."
            secure_code = 'service_key = os.environ["SERVICE_API_KEY"]'
        practices = [
            "Rotate exposed credentials; deletion from the current file alone does not invalidate them.",
            "Use scoped, short-lived credentials and monitor their usage.",
        ]
    elif _match_type(vulnerability_type, "weak cryptography", "weak password", "password hashing"):
        safe_remediation_override = True
        root_cause = (
            "The scanner reports a weak or unsuitable cryptographic primitive. "
            "Verify whether the operation protects passwords, signatures, transport, or another security property before selecting a replacement."
        )
        why_vulnerable = (
            "Legacy or fast general-purpose hashes can be brute-forced when used for password storage; "
            "obsolete algorithms may not provide the required cryptographic security."
        )
        scenario = "An attacker who obtains stored hashes or can influence the cryptographic operation may exploit the specific algorithm weakness."
        conditions = "Impact depends on the algorithm, its use, key management, and whether an attacker can access the protected data."
        steps = [
            "Identify the protected asset and replace the weak primitive with a vetted algorithm appropriate to that purpose.",
            "For passwords, use a password-hashing function such as Argon2id with a reviewed work factor; do not use plain SHA-256.",
            "For other cryptographic uses, use a current platform/library primitive and suitable key management.",
            "Plan migration of stored values and test verification/compatibility before rollout.",
        ]
        password_hashing = (
            "password" in code
            or "password" in vulnerability_type.lower()
            or "password" in description.lower()
        )
        if password_hashing:
            cwe_id = "CWE-916"
            references = ["https://cwe.mitre.org/data/definitions/916.html"]
            if language == "python":
                recommendation = "Use Argon2id through a maintained password-hashing library; do not replace password storage with plain SHA-256."
                secure_code = (
                    "from argon2 import PasswordHasher\n"
                    "password_hasher = PasswordHasher()\n"
                    "stored_hash = password_hasher.hash(password)\n"
                    "password_hasher.verify(stored_hash, password)"
                )
            else:
                recommendation = (
                    "Use a maintained password-hashing library such as Spring Security's BCryptPasswordEncoder "
                    "(or a reviewed Argon2id implementation); never use plain SHA-256 for password storage."
                )
                secure_code = (
                    "PasswordEncoder encoder = new BCryptPasswordEncoder();\n"
                    "String storedHash = encoder.encode(rawPassword);\n"
                    "boolean matches = encoder.matches(rawPassword, storedHash);"
                )
        else:
            recommendation = "Select a current, vetted cryptographic primitive for the specific use and manage its keys securely."
            secure_code = None
        practices = [
            "Use maintained cryptographic libraries rather than implementing primitives yourself.",
            "Treat key management and algorithm migration as part of the fix.",
        ]
    elif _match_type(vulnerability_type, "insecure deserialization"):
        safe_remediation_override = True
        root_cause = (
            "The scanner reports a deserialization operation that may process untrusted data. "
            "Confirm the input source and the formats/classes accepted by the operation."
        )
        why_vulnerable = "Some native object formats can instantiate unexpected types or trigger dangerous behavior during object reconstruction."
        scenario = "If an attacker can supply serialized input, crafted data may cause unsafe object creation or downstream operations."
        conditions = "Untrusted input must reach the deserializer and the selected format or class set must permit unsafe behavior."
        steps = [
            "Do not deserialize untrusted data using native object serialization.",
            "Prefer a data-only format and validate it against an explicit schema and size limits.",
            "If native serialization is unavoidable, enforce a strict type allowlist and isolate the operation.",
            "Add tests for unexpected object types, malformed input, and oversized payloads.",
        ]
        recommendation = "Use a data-only, schema-validated format for untrusted input; avoid native object deserialization."
        secure_code = None
        practices = [
            "Validate type, size, and structure before processing input.",
            "Keep deserialization boundaries isolated and monitored.",
        ]
    else:
        root_cause = (
            f"The scanner reported {vulnerability_type} at {location}: {description} "
            "Review the cited rule and surrounding data flow to identify the exact unsafe operation."
        )
        why_vulnerable = (
            f"The reported behavior ({description}) may violate the security assumptions for {vulnerability_type}. "
            "The source-level cause requires validation in its calling and data-flow context."
        )
        scenario = (
            f"If an attacker can reach the reported behavior and control its relevant inputs, "
            f"they may attempt to abuse the {vulnerability_type.lower()} condition."
        )
        conditions = (
            "Exploitability depends on reachability, attacker control of relevant inputs, "
            "runtime configuration, and any existing compensating controls."
        )
        steps = [
            f"Review {location} and the scanner observation: {description}",
            f"Trace the affected value from its source to the {vulnerability_type.lower()} operation.",
            "Replace the unsafe operation with the language or framework's documented secure API.",
            "Add a regression test for the relevant untrusted input and expected safe behavior.",
        ]
        recommendation = (
            f"Investigate the operation described by the scanner at {location}. "
            "Trace its inputs and apply the documented secure API appropriate to the confirmed root cause."
        )
        secure_code = None
        practices = [
            "Validate the finding in application context before marking it fixed or accepted.",
            "Add a regression test and keep security controls close to the sensitive operation.",
        ]

    if is_potential:
        confidence_note = (
            "This is classified as a potential finding; the report does not assert exploitability. "
            "Validate the data flow and runtime conditions before prioritizing a code change."
        )
    else:
        confidence_note = (
            "The scanner reported this pattern, but static analysis alone does not prove a complete exploit path. "
            "Validate the code path and its runtime context."
        )

    return {
        "cwe_id": cwe_id,
        "root_cause": root_cause,
        "why_vulnerable": why_vulnerable,
        "attack_scenario": scenario,
        "exploitation_conditions": conditions,
        "steps_to_fix": steps,
        "security_best_practices": practices,
        "references": references,
        "confidence": "Medium",
        "confidence_note": confidence_note,
        "recommendation": recommendation,
        "secure_code": secure_code,
        "corrected_code": secure_code,
        "secure_code_source": "rule-based" if secure_code else "unavailable",
        "safe_remediation_override": safe_remediation_override,
        "explanation": description,
        "impact": (
            f"Potential impact depends on exploitability and application context. "
            f"{vulnerability_type} may affect confidentiality, integrity, or availability as described by the scanner."
        ),
    }
