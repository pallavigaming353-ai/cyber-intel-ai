"""Pydantic schemas and role/permission constants for CYBER INTEL AI."""

from __future__ import annotations

import re
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}$")


class Role(str, Enum):
    SUPER_ADMIN = "super_admin"
    ADMIN = "admin"
    SENIOR_OFFICER = "senior_officer"
    INVESTIGATING_OFFICER = "investigating_officer"
    AUDITOR = "auditor"


# Strict numeric hierarchy used to block peer/upward account management (SEC-04 / NEW-02).
ROLE_RANK: dict[Role, int] = {
    Role.SUPER_ADMIN: 100,
    Role.ADMIN: 80,
    Role.SENIOR_OFFICER: 50,
    Role.INVESTIGATING_OFFICER: 30,
    Role.AUDITOR: 20,
}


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
        "investigations:read_own",
        "investigations:read_department",
        "osint:run",
        "evidence:manage",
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

ALL_PERMISSIONS: frozenset[str] = frozenset(
    perm for perms in ROLE_DEFAULT_PERMISSIONS.values() for perm in perms
)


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
        if not _EMAIL_RE.match(cleaned) or ".." in cleaned:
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


class RotatePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=12, max_length=128)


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
    must_rotate_password: bool = False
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


class ReactivateOfficerRequest(BaseModel):
    reason: str = Field(..., min_length=5, max_length=500)


# ---------------------------------------------------------------------------
# Investigation Schemas
# ---------------------------------------------------------------------------

class IdentifierType(str, Enum):
    PHONE = "phone"
    EMAIL = "email"
    USERNAME = "username"
    SOCIAL_URL = "social_url"
    DOMAIN = "domain"
    IP_ADDRESS = "ip_address"
    OTHER = "other"


class CaseStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"
    ARCHIVED = "archived"


class CreateInvestigationRequest(BaseModel):
    case_reference: str = Field(..., min_length=3, max_length=120)
    title: str = Field(..., min_length=3, max_length=200)
    lawful_purpose: str = Field(..., min_length=10, max_length=1000)
    identifier_type: IdentifierType
    identifier_value: str = Field(..., min_length=2, max_length=300)


class UpdateInvestigationRequest(BaseModel):
    title: Optional[str] = Field(default=None, min_length=3, max_length=200)
    lawful_purpose: Optional[str] = Field(default=None, min_length=10, max_length=1000)
    status: Optional[CaseStatus] = None


class ShareInvestigationRequest(BaseModel):
    officer_user_ids: list[str] = Field(..., max_length=50)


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
    shared_with: list[str] = Field(default_factory=list)
    created_at: str


class AuditVerifyResponse(BaseModel):
    valid: bool
    total_entries: int
    broken_at_seq: Optional[int] = None
    detail: str
    details: Optional[dict[str, Any]] = None
