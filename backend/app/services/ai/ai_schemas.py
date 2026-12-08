import re
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator


def _official_https_references(references: list[str]) -> list[str]:
    trusted_hosts = {
        "cwe.mitre.org",
        "owasp.org",
        "cheatsheetseries.owasp.org",
        "docs.python.org",
        "docs.oracle.com",
    }
    return [
        reference
        for reference in references
        if (parsed := urlsplit(reference)).scheme == "https"
        and (parsed.hostname or "").lower() in trusted_hosts
        and parsed.username is None
        and parsed.password is None
    ]


class FindingAIResponse(BaseModel):
    summary: str = Field(min_length=1, max_length=5000)
    vulnerability_type: str = Field(min_length=1, max_length=200)
    cwe_id: str | None = Field(default=None, max_length=30)
    severity: Literal["Critical", "High", "Medium", "Low", "Informational"]
    root_cause: str = Field(min_length=1, max_length=5000)
    why_vulnerable: str = Field(default="", max_length=5000)
    attack_scenario: str = Field(default="", max_length=5000)
    exploitation_conditions: str = Field(default="", max_length=5000)
    impact: str = Field(min_length=1, max_length=5000)
    recommendation: str = Field(min_length=1, max_length=5000)
    secure_code: str | None = Field(default=None, max_length=10000)
    changes_explained: list[str] = Field(default_factory=list, max_length=20)
    steps_to_fix: list[str] = Field(default_factory=list, max_length=20)
    security_best_practices: list[str] = Field(default_factory=list, max_length=20)
    confidence: Literal["Low", "Medium", "High"]
    references: list[str] = Field(default_factory=list, max_length=20)
    ai_generated: bool = True

    @field_validator("cwe_id")
    @classmethod
    def validate_cwe_format(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"CWE-\d{1,5}", value, flags=re.IGNORECASE):
            raise ValueError("CWE ID must use the CWE-<number> format")
        return value.upper() if value else None

    @field_validator("references")
    @classmethod
    def retain_official_references(cls, value: list[str]) -> list[str]:
        return _official_https_references(value)


class ReviewCandidate(BaseModel):
    vulnerability_type: str = Field(min_length=1, max_length=200)
    cwe_id: str | None = Field(default=None, max_length=30)
    rule_id: str | None = Field(default=None, max_length=100)
    severity: Literal["Critical", "High", "Medium", "Low", "Informational"] = "Medium"
    line_number: int | None = Field(default=None, ge=1)
    code_snippet: str | None = Field(default=None, max_length=1000)
    description: str = Field(min_length=1, max_length=5000)
    recommendation: str | None = Field(default=None, max_length=5000)
    secure_code: str | None = Field(default=None, max_length=10000)
    root_cause: str = Field(default="", max_length=5000)
    why_vulnerable: str = Field(default="", max_length=5000)
    attack_scenario: str = Field(default="", max_length=5000)
    exploitation_conditions: str = Field(default="", max_length=5000)
    impact: str = Field(default="", max_length=5000)
    steps_to_fix: list[str] = Field(default_factory=list, max_length=20)
    security_best_practices: list[str] = Field(default_factory=list, max_length=20)
    references: list[str] = Field(default_factory=list, max_length=20)
    confidence: Literal["Low", "Medium", "High"] = "Medium"

    @field_validator("cwe_id")
    @classmethod
    def validate_cwe_format(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"CWE-\d{1,5}", value, flags=re.IGNORECASE):
            raise ValueError("CWE ID must use the CWE-<number> format")
        return value.upper() if value else None

    @field_validator("references")
    @classmethod
    def retain_official_references(cls, value: list[str]) -> list[str]:
        return _official_https_references(value)


class CodeReviewResponse(BaseModel):
    summary: str = Field(min_length=1, max_length=5000)
    candidates: list[ReviewCandidate] = Field(default_factory=list, max_length=50)
    ai_generated: bool = True


class SecuritySummaryResponse(BaseModel):
    summary: str = Field(min_length=1, max_length=5000)
    critical_summary: str = Field(min_length=1, max_length=5000)
    high_risk_summary: str = Field(min_length=1, max_length=5000)
    common_patterns: list[str] = Field(default_factory=list, max_length=50)
    remediation_priorities: list[str] = Field(default_factory=list, max_length=50)
    ai_generated: bool = True
