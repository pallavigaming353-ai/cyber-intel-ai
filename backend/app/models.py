"""Pydantic schemas and role/permission constants for CYBER INTEL AI."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator


class Role(str, Enum):
    SUPER_ADMIN = "super_admin"
    HQ_ADMIN = "hq_admin"
    CELL_ADMIN = "cell_admin"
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
        "admin:security:read",
        "admin:exports:read",
        "admin:system_test",
        "hq:manage_cells",
        "hq:manage_users",
        "hq:inspection:request",
        "hq:inspection:view_approved",
        "investigations:read_all",
        "investigations:create",
        "osint:run",
        "evidence:manage",
        "reports:export",
    ],
    # HQ Admin: independent HQ administration + controlled inspection request workflow.
    # Deliberately EXCLUDES unrestricted access to Cyber Cell operational searches.
    Role.HQ_ADMIN: [
        "admin:overview",
        "admin:officers:read",
        "admin:officers:approve",
        "admin:officers:manage_roles",
        "admin:officers:suspend",
        "admin:sessions:revoke",
        "admin:audit:read",
        "admin:audit:verify",
        "admin:security:read",
        "admin:exports:read",
        "hq:manage_cells",
        "hq:manage_users",
        "hq:inspection:request",
        "hq:inspection:view_approved",
        "osint:run",
    ],
    # Cyber Cell Admin (Cell Incharge): manages own cell's officers, operational activity,
    # and approves/rejects/revokes incoming HQ inspection requests for their own cell only.
    Role.CELL_ADMIN: [
        "cell:manage_officers",
        "cell:searches:read_own_cell",
        "cell:inspection:decide",
        "cell:access_history:read",
        "investigations:create",
        "investigations:read_own",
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
        "admin:security:read",
        "admin:exports:read",
        "admin:system_test",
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
        "admin:security:read",
        "admin:exports:read",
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
    cyber_cell_id: Optional[str] = None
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
    cyber_cell_id: Optional[str] = Field(default=None, max_length=64)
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
    cyber_cell_id: Optional[str] = Field(default=None, max_length=64)
    permissions: Optional[list[str]] = None
    reason: str = Field(..., min_length=3, max_length=500)


class SuspendOfficerRequest(BaseModel):
    reason: str = Field(..., min_length=5, max_length=500)


# ---------------------------------------------------------------------------
# Investigations & Phase 3 OSINT Schemas
# ---------------------------------------------------------------------------

class IdentifierType(str, Enum):
    PHONE = "phone"
    EMAIL = "email"
    USERNAME = "username"
    SOCIAL_URL = "social_url"
    DOMAIN = "domain"
    IP_ADDRESS = "ip_address"
    OTHER = "other"


class OSINTModuleName(str, Enum):
    DOMAIN = "domain"
    IP = "ip"
    EMAIL = "email"
    PHONE = "phone"
    USERNAME = "username"
    SOCIAL = "social"
    WEB = "web"
    THREAT = "threat"


class DataStatus(str, Enum):
    FOUND = "found"
    NOT_FOUND = "not_found"
    UNAVAILABLE = "unavailable"
    RATE_LIMITED = "rate_limited"
    NOT_CONFIGURED = "not_configured"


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


class OSINTPlanRequest(BaseModel):
    identifier_value: str = Field(..., min_length=2, max_length=300)
    identifier_type: Optional[IdentifierType] = None


class VerifyFindingRequest(BaseModel):
    verification_status: Literal["verified", "rejected", "unverified"]
    verification_note: str = Field(..., min_length=5, max_length=500)


class RunOSINTRequest(BaseModel):
    modules: list[OSINTModuleName] = Field(..., min_length=1, max_length=8)
    identifier_value: Optional[str] = Field(default=None, max_length=300)
    search_purpose: Optional[str] = Field(default=None, min_length=5, max_length=500)


class OSINTFindingRecord(BaseModel):
    finding_id: str
    run_id: str
    case_id: str
    officer_id: str
    module: str
    category: str
    source_name: str
    source_url: str
    collected_at: str
    data_status: DataStatus
    confidence: str
    verification_status: str
    summary: str
    data: dict[str, Any] = Field(default_factory=dict)
    evidence_sha256: str = ""
    evidence_classification: str = "indicator"
    source_reliability: str = "D_unverified_open"
    match_reasoning: str = ""
    false_positive_warnings: list[str] = Field(default_factory=list)
    is_duplicate: bool = False
    duplicate_of_finding_id: Optional[str] = None


class OSINTRunResponse(BaseModel):
    run_id: str
    case_id: str
    officer_id: str
    identifier_value: str
    lawful_purpose: str
    modules_requested: list[str]
    sources_consulted: list[str]
    status: str
    created_at: str
    findings: list[OSINTFindingRecord]
    quality_summary: dict[str, Any] = Field(default_factory=dict)


class AuditVerifyResponse(BaseModel):
    valid: bool
    total_entries: int
    broken_at_seq: Optional[int] = None
    detail: str
    details: Optional[dict[str, Any]] = None


# ---------------------------------------------------------------------------
# Case-Free Officer OSINT Search & HQ / Cyber Cell Governance Schemas
# ---------------------------------------------------------------------------

class DirectOSINTSearchRequest(BaseModel):
    module: OSINTModuleName
    identifier_value: str = Field(..., min_length=2, max_length=300)
    case_id: Optional[str] = Field(default=None, max_length=64)


class CreateCyberCellRequest(BaseModel):
    cell_id: str = Field(..., min_length=3, max_length=40, pattern=r"^[A-Za-z0-9_-]+$")
    cell_name: str = Field(..., min_length=3, max_length=140)
    jurisdiction: str = Field(..., min_length=2, max_length=140)
    incharge_user_id: Optional[str] = Field(default=None, max_length=64)


class AssignOfficerCellRequest(BaseModel):
    cyber_cell_id: str = Field(..., min_length=3, max_length=40)
    make_cell_admin: bool = False
    reason: str = Field(default="Organisational cell assignment", min_length=3, max_length=300)


class InspectionPurposeCategory(str, Enum):
    PERFORMANCE_MONITORING = "performance_monitoring"
    WORK_VERIFICATION = "work_verification"
    ADMINISTRATIVE_INSPECTION = "administrative_inspection"
    COMPLIANCE_REVIEW = "compliance_review"
    INTERNAL_AUDIT = "internal_audit"
    AUTHORISED_INVESTIGATION = "authorised_investigation"


class InspectionScopeType(str, Enum):
    OFFICER_HISTORY = "officer_history"
    SEARCH_IDS = "search_ids"
    DATE_RANGE = "date_range"
    FINDINGS = "findings"


class CreateInspectionRequest(BaseModel):
    target_cell_id: str = Field(..., min_length=3, max_length=40)
    purpose_category: InspectionPurposeCategory
    reason: str = Field(..., min_length=10, max_length=1000)
    scope_type: InspectionScopeType
    officer_ids: list[str] = Field(default_factory=list)
    search_ids: list[str] = Field(default_factory=list)
    date_from: Optional[str] = None
    date_to: Optional[str] = None
    requested_duration_hours: int = Field(..., ge=1, le=168)


class InspectionDecisionRequest(BaseModel):
    decision_note: str = Field(..., min_length=5, max_length=500)
    approved_duration_hours: Optional[int] = Field(default=None, ge=1, le=168)


class RevokeInspectionRequest(BaseModel):
    reason: str = Field(..., min_length=5, max_length=500)
