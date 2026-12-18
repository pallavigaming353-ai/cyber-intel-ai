"""Pydantic schemas and role/permission constants for CYBER INTEL AI."""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator


class Role(str, Enum):
    SUPER_ADMIN = "super_admin"
    ADMIN = "admin"
    SENIOR_OFFICER = "senior_officer"
    INVESTIGATING_OFFICER = "investigating_officer"
    AUDITOR = "auditor"


class AccountStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    SUSPENDED = "suspended"


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


ROLE_DEFAULT_PERMISSIONS: dict[Role, list[str]] = {
    Role.SUPER_ADMIN: [
        "admin:overview",
        "admin:officers:read",
        "admin:officers:approve",
        "admin:officers:manage_roles",
        "admin:officers:suspend",
        "admin:sessions:revoke",
        "admin:audit:read",
        "admin:audit:verify",
        "investigations:read_all",
        "investigations:create",
        "osint:run",
        "reports:export",
    ],
    Role.ADMIN: [
        "admin:overview",
        "admin:officers:read",
        "admin:officers:approve",
        "admin:officers:manage_roles",
        "admin:officers:suspend",
        "admin:sessions:revoke",
        "admin:audit:read",
        "admin:audit:verify",
        "investigations:read_all",
    ],
    Role.SENIOR_OFFICER: [
        "investigations:create",
        "investigations:read_own",
        "investigations:read_department",
        "osint:run",
        "evidence:manage",
        "reports:export",
    ],
    Role.INVESTIGATING_OFFICER: [
        "investigations:create",
        "investigations:read_own",
        "osint:run",
        "evidence:manage",
        "reports:export",
    ],
    Role.AUDITOR: [
        "admin:overview",
        "admin:officers:read",
        "admin:audit:read",
        "admin:audit:verify",
        "investigations:read_all",
    ],
}


# ---------------------------------------------------------------------------
# Auth Request / Response Schemas
# ---------------------------------------------------------------------------

class OfficerRegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=5, max_length=254)
    password: str = Field(..., min_length=10, max_length=128)
    phone: Optional[str] = Field(default=None, max_length=24)
    department: str = Field(..., min_length=2, max_length=120)
    designation: str = Field(..., min_length=2, max_length=120)
    jurisdiction: str = Field(..., min_length=2, max_length=120)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if "@" not in cleaned or "." not in cleaned.split("@")[-1]:
            raise ValueError("Invalid email address format")
        return cleaned


class GoogleOAuthRequest(BaseModel):
    id_token: str = Field(..., min_length=10)
    department: str = Field(default="Pending Verification", max_length=120)
    designation: str = Field(default="Pending Verification", max_length=120)
    jurisdiction: str = Field(default="Pending Verification", max_length=120)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        return v.strip().lower()


class OfficerProfile(BaseModel):
    id: str
    officer_id: Optional[str]
    full_name: str
    email: str
    phone: Optional[str]
    phone_verified: bool
    auth_provider: str
    role: Role
    department: str
    designation: str
    jurisdiction: str
    permissions: list[str]
    account_status: AccountStatus
    approval_status: ApprovalStatus
    approved_by: Optional[str]
    approved_at: Optional[str]
    rejection_reason: Optional[str]
    created_at: str
    last_login_at: Optional[str]


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_seconds: int
    officer: OfficerProfile


# ---------------------------------------------------------------------------
# Admin Request / Response Schemas
# ---------------------------------------------------------------------------

class ApproveOfficerRequest(BaseModel):
    role: Role = Role.INVESTIGATING_OFFICER
    department: Optional[str] = Field(default=None, max_length=120)
    designation: Optional[str] = Field(default=None, max_length=120)
    jurisdiction: Optional[str] = Field(default=None, max_length=120)
    custom_permissions: Optional[list[str]] = None
    verification_note: str = Field(
        ...,
        min_length=5,
        max_length=500,
        description="Offline identity / credential verification reference",
    )


class RejectOfficerRequest(BaseModel):
    reason: str = Field(..., min_length=5, max_length=500)


class UpdateRoleRequest(BaseModel):
    role: Role
    department: Optional[str] = Field(default=None, max_length=120)
    jurisdiction: Optional[str] = Field(default=None, max_length=120)
    permissions: Optional[list[str]] = None
    reason: str = Field(..., min_length=3, max_length=500)


class SuspendOfficerRequest(BaseModel):
    reason: str = Field(..., min_length=5, max_length=500)


# ---------------------------------------------------------------------------
# Phase 1 Investigation Scaffold Schemas
# ---------------------------------------------------------------------------

class IdentifierType(str, Enum):
    PHONE = "phone"
    EMAIL = "email"
    USERNAME = "username"
    SOCIAL_URL = "social_url"
    DOMAIN = "domain"
    IP_ADDRESS = "ip_address"
    OTHER = "other"


class CreateInvestigationRequest(BaseModel):
    case_reference: str = Field(..., min_length=3, max_length=120)
    title: str = Field(..., min_length=3, max_length=200)
    lawful_purpose: str = Field(..., min_length=10, max_length=1000)
    identifier_type: IdentifierType
    identifier_value: str = Field(..., min_length=2, max_length=300)


class InvestigationRecord(BaseModel):
    id: str
    case_id: str
    case_reference: str
    title: str
    lawful_purpose: str
    identifier_type: str
    identifier_value: str
    status: str
    owner_user_id: str
    owner_officer_id: str
    created_at: str


class AuditVerifyResponse(BaseModel):
    valid: bool
    total_entries: int
    broken_at_seq: Optional[int] = None
    detail: str
    details: Optional[dict[str, Any]] = None
