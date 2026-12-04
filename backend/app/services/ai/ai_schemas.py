from typing import Literal

from pydantic import BaseModel, Field


class FindingAIResponse(BaseModel):
    summary: str = Field(min_length=1, max_length=5000)
    vulnerability_type: str = Field(min_length=1, max_length=200)
    cwe_id: str | None = Field(default=None, max_length=30)
    severity: Literal["Critical", "High", "Medium", "Low", "Informational"]
    root_cause: str = Field(min_length=1, max_length=5000)
    impact: str = Field(min_length=1, max_length=5000)
    recommendation: str = Field(min_length=1, max_length=5000)
    secure_code: str | None = Field(default=None, max_length=10000)
    changes_explained: list[str] = Field(default_factory=list, max_length=20)
    confidence: Literal["Low", "Medium", "High"]
    references: list[str] = Field(default_factory=list, max_length=20)
    ai_generated: bool = True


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
    confidence: Literal["Low", "Medium", "High"] = "Medium"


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
