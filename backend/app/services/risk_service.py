SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "informational": 1,
}


def calculate_risk_score(findings: list[object]) -> int:
    score = 0
    for finding in findings:
        severity = str(getattr(finding, "severity", "")).lower()
        score += SEVERITY_WEIGHTS.get(severity, 0)
    return min(100, score)


RISK_FORMULA = (
    "The estimated risk score is the sum of finding weights "
    "(Critical=25, High=15, Medium=8, Low=3, Informational=1), capped at 100. "
    "It is not a guarantee of insecurity or security."
)
