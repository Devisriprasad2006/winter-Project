import re


SECRET_PATTERNS = (
    re.compile(r"(?i)(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*[\"'][^\"']+[\"']"),
    re.compile(r"(?i)(bearer\s+[A-Za-z0-9._~+/=-]{8,})"),
)


def redact_source(source: str, max_chars: int = 4000) -> str:
    redacted = source
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_CREDENTIAL]", redacted)
    return redacted[:max_chars]
