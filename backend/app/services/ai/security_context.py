import re


SECRET_PATTERNS = (
    re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*[\"'][^\"']+[\"']"),
    re.compile(r"(?i)(bearer\s+[A-Za-z0-9._~+/=-]{8,})"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
)


def redact_source(source: str, max_chars: int = 4000) -> str:
    redacted = source
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_CREDENTIAL]", redacted)
    return redacted[:max_chars]


def extract_code_context(
    source: str,
    line_number: int,
    radius: int = 15,
    max_chars: int = 4000,
) -> str:
    if not source:
        return ""
    lines = source.splitlines()
    if not lines:
        return ""
    clamped = max(1, min(line_number, len(lines)))
    start = max(1, clamped - radius)
    end = min(len(lines), clamped + radius)
    numbered = [f"L{idx}: {lines[idx - 1]}" for idx in range(start, end + 1)]
    return redact_source("\n".join(numbered), max_chars=max_chars)


def format_numbered_source(source: str, max_chars: int = 12000) -> str:
    if not source:
        return ""
    lines = source.splitlines()
    numbered = [f"L{idx}: {line}" for idx, line in enumerate(lines, start=1)]
    return redact_source("\n".join(numbered), max_chars=max_chars)
