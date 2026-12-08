from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator


class RegisterRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)

    @field_validator("name")
    @classmethod
    def trim_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Name must contain a non-whitespace character")
        return normalized


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserResponse(BaseModel):
    id: str
    name: str
    email: str
    created_at: datetime

    model_config = {"from_attributes": True}


class ProfileUpdateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=100)

    @field_validator("name")
    @classmethod
    def trim_name(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Name must contain a non-whitespace character")
        return normalized


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=12, max_length=128)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


class DeleteAccountRequest(BaseModel):
    password: str = Field(min_length=1, max_length=128)


class RecommendationResponse(BaseModel):
    explanation: str
    impact: str
    secure_recommendation: str
    corrected_code: str | None
    analysis_details: dict[str, object] | None = None
    ai_generated: bool = False

    model_config = {"from_attributes": True}


class VulnerabilityResponse(BaseModel):
    id: str
    scan_id: str
    rule_id: str
    vulnerability_type: str
    severity: str
    file_name: str
    line_number: int
    code_snippet: str | None
    description: str
    scanner_source: str
    status: str
    recommendation: RecommendationResponse | None = None

    model_config = {"from_attributes": True}


class FindingStatusUpdate(BaseModel):
    status: str = Field(pattern="^(open|in_progress|fixed|accepted_risk)$")


class ScanResponse(BaseModel):
    id: str
    filename: str
    programming_language: str
    status: str
    lines_of_code: int
    risk_score: int
    error_message: str | None = None
    ai_status: str = "unavailable"
    created_at: datetime
    completed_at: datetime | None = None

    model_config = {"from_attributes": True}
