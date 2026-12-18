"""Authentication endpoints: registration, login, Google OAuth (pending-gated), password rotation, and session logout."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.audit import record_audit_event
from app.database import utc_now_iso
from app.models import (
    AccountStatus,
    ApprovalStatus,
    AuthTokenResponse,
    GoogleOAuthRequest,
    LoginRequest,
    OfficerProfile,
    OfficerRegisterRequest,
    Role,
    RotatePasswordRequest,
)
from app.rbac import get_client_ip, get_current_officer, row_to_officer_profile
from app.security import create_access_token, hash_password, verify_password

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _issue_session_token(request: Request, conn, officer_row) -> AuthTokenResponse:
    settings = request.app.state.settings
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    exp_dt = now_dt + timedelta(minutes=settings.jwt_expire_minutes)
    jti = str(uuid.uuid4())

    conn.execute(
        """
        INSERT INTO sessions (jti, user_id, ip_address, user_agent, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            jti,
            officer_row["id"],
            get_client_ip(request),
            request.headers.get("user-agent", "unknown")[:250],
            now_dt.isoformat(),
            exp_dt.isoformat(),
        ),
    )
    conn.execute(
        "UPDATE officers SET last_login_at = ?, updated_at = ? WHERE id = ?",
        (now_dt.isoformat(), now_dt.isoformat(), officer_row["id"]),
    )
    updated_row = conn.execute(
        "SELECT * FROM officers WHERE id = ?", (officer_row["id"],)
    ).fetchone()

    token, _ = create_access_token(
        subject=officer_row["id"],
        role=officer_row["role"],
        jti=jti,
        secret_key=settings.jwt_secret_key,
        expires_minutes=settings.jwt_expire_minutes,
        extra_claims={
            "officer_id": officer_row["officer_id"],
            "status": officer_row["account_status"],
        },
    )
    return AuthTokenResponse(
        access_token=token,
        expires_in_seconds=settings.jwt_expire_minutes * 60,
        officer=row_to_officer_profile(updated_row),
    )


@router.post("/register", response_model=OfficerProfile, status_code=status.HTTP_201_CREATED)
def register_officer(payload: OfficerRegisterRequest, request: Request) -> OfficerProfile:
    """Create a pending officer registration (never auto-approves or issues an Officer ID)."""
    db = request.app.state.db
    ip = get_client_ip(request)
    now = utc_now_iso()
    user_id = str(uuid.uuid4())
    bool_false = False if db.dialect == "postgresql" else 0

    with db.connection() as conn:
        existing = conn.execute(
            "SELECT id FROM officers WHERE email = ?", (payload.email,)
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this official email already exists.",
            )

        conn.execute(
            """
            INSERT INTO officers (
                id, officer_id, full_name, email, phone, phone_verified,
                password_hash, auth_provider, role, department, designation,
                jurisdiction, permissions_json, account_status, approval_status,
                must_rotate_password, created_at, updated_at
            ) VALUES (?, NULL, ?, ?, ?, ?, ?, 'local', ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                payload.full_name.strip(),
                payload.email,
                payload.phone.strip() if payload.phone else None,
                bool_false,
                hash_password(payload.password),
                Role.INVESTIGATING_OFFICER.value,
                payload.department.strip(),
                payload.designation.strip(),
                payload.jurisdiction.strip(),
                AccountStatus.PENDING.value,
                ApprovalStatus.PENDING.value,
                bool_false,
                now,
                now,
            ),
        )
        record_audit_event(
            conn,
            action="auth.officer_registered_pending",
            actor_user_id=user_id,
            actor_role=Role.INVESTIGATING_OFFICER.value,
            severity="info",
            target_type="officer",
            target_id=user_id,
            ip_address=ip,
            details={
                "email": payload.email,
                "department": payload.department.strip(),
                "auth_provider": "local",
            },
        )
        row = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        return row_to_officer_profile(row)


@router.post("/oauth/google", response_model=AuthTokenResponse)
def google_oauth_signin(payload: GoogleOAuthRequest, request: Request) -> AuthTokenResponse:
    """Authenticate via Google OAuth 2.0 ID token (strictly pending-gated for new officers)."""
    settings = request.app.state.settings
    db = request.app.state.db
    verifier = request.app.state.google_verifier
    ip = get_client_ip(request)
    bool_false = False if db.dialect == "postgresql" else 0

    try:
        claims = verifier(payload.id_token, settings.google_oauth_client_id)
    except ValueError as exc:
        with db.connection() as conn:
            record_audit_event(
                conn,
                action="auth.google_oauth_failed",
                severity="warning",
                ip_address=ip,
                details={"reason": str(exc)},
            )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    now = utc_now_iso()
    with db.connection() as conn:
        row = conn.execute(
            "SELECT * FROM officers WHERE external_auth_sub = ? OR email = ?",
            (claims["sub"], claims["email"]),
        ).fetchone()

        if row is None:
            user_id = str(uuid.uuid4())
            conn.execute(
                """
                INSERT INTO officers (
                    id, officer_id, full_name, email, phone, phone_verified,
                    password_hash, auth_provider, external_auth_sub, role,
                    department, designation, jurisdiction, permissions_json,
                    account_status, approval_status, must_rotate_password, created_at, updated_at
                ) VALUES (?, NULL, ?, ?, NULL, ?, NULL, 'google', ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    claims["name"],
                    claims["email"],
                    bool_false,
                    claims["sub"],
                    Role.INVESTIGATING_OFFICER.value,
                    payload.department.strip(),
                    payload.designation.strip(),
                    payload.jurisdiction.strip(),
                    AccountStatus.PENDING.value,
                    ApprovalStatus.PENDING.value,
                    bool_false,
                    now,
                    now,
                ),
            )
            record_audit_event(
                conn,
                action="auth.google_registered_pending",
                actor_user_id=user_id,
                actor_role=Role.INVESTIGATING_OFFICER.value,
                severity="info",
                target_type="officer",
                target_id=user_id,
                ip_address=ip,
                details={"email": claims["email"], "auth_provider": "google"},
            )
            row = conn.execute("SELECT * FROM officers WHERE id = ?", (user_id,)).fetchone()
        elif row["account_status"] == AccountStatus.SUSPENDED.value:
            record_audit_event(
                conn,
                action="auth.suspended_login_blocked",
                actor_user_id=row["id"],
                actor_officer_id=row["officer_id"],
                actor_role=row["role"],
                severity="security_alert",
                ip_address=ip,
                details={"provider": "google"},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is suspended. Contact your Cyber Nodal Administrator.",
            )

        record_audit_event(
            conn,
            action="auth.login_success",
            actor_user_id=row["id"],
            actor_officer_id=row["officer_id"],
            actor_role=row["role"],
            severity="info",
            ip_address=ip,
            details={"provider": "google", "account_status": row["account_status"]},
        )
        return _issue_session_token(request, conn, row)


@router.post("/login", response_model=AuthTokenResponse)
def login_officer(payload: LoginRequest, request: Request) -> AuthTokenResponse:
    """Authenticate an officer with official email and password."""
    db = request.app.state.db
    ip = get_client_ip(request)

    with db.connection() as conn:
        row = conn.execute(
            "SELECT * FROM officers WHERE email = ?", (payload.email,)
        ).fetchone()
        if not row or not verify_password(payload.password, row["password_hash"]):
            record_audit_event(
                conn,
                action="auth.login_failed",
                actor_user_id=row["id"] if row else None,
                actor_officer_id=row["officer_id"] if row else None,
                severity="warning",
                ip_address=ip,
                details={"email": payload.email},
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
            )

        if row["account_status"] == AccountStatus.SUSPENDED.value:
            record_audit_event(
                conn,
                action="auth.suspended_login_blocked",
                actor_user_id=row["id"],
                actor_officer_id=row["officer_id"],
                actor_role=row["role"],
                severity="security_alert",
                ip_address=ip,
                details={"email": payload.email},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is suspended. Contact your administrator.",
            )

        record_audit_event(
            conn,
            action="auth.login_success",
            actor_user_id=row["id"],
            actor_officer_id=row["officer_id"],
            actor_role=row["role"],
            severity="info",
            ip_address=ip,
            details={"provider": "local", "account_status": row["account_status"]},
        )
        return _issue_session_token(request, conn, row)


@router.post("/rotate-password", response_model=OfficerProfile)
def rotate_password(
    payload: RotatePasswordRequest,
    request: Request,
    officer: OfficerProfile = Depends(get_current_officer),
) -> OfficerProfile:
    """Rotate password (mandatory after initial Super Admin bootstrap)."""
    if payload.current_password == payload.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must differ from current password.",
        )

    db = request.app.state.db
    now = utc_now_iso()
    bool_false = False if db.dialect == "postgresql" else 0

    with db.connection() as conn:
        row = conn.execute("SELECT * FROM officers WHERE id = ?", (officer.id,)).fetchone()
        if not row or not verify_password(payload.current_password, row["password_hash"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Current password is incorrect.",
            )
        conn.execute(
            "UPDATE officers SET password_hash = ?, must_rotate_password = ?, updated_at = ? WHERE id = ?",
            (hash_password(payload.new_password), bool_false, now, officer.id),
        )
        record_audit_event(
            conn,
            action="auth.password_rotated",
            actor_user_id=officer.id,
            actor_officer_id=officer.officer_id,
            actor_role=officer.role.value,
            severity="info",
            target_type="officer",
            target_id=officer.id,
            ip_address=get_client_ip(request),
            details={"cleared_mandatory_rotation": True},
        )
        updated = conn.execute("SELECT * FROM officers WHERE id = ?", (officer.id,)).fetchone()
        return row_to_officer_profile(updated)


@router.post("/logout")
def logout_officer(
    request: Request,
    officer: OfficerProfile = Depends(get_current_officer),
) -> dict[str, str]:
    """Revoke the current session immediately."""
    db = request.app.state.db
    jti = getattr(request.state, "current_jti", None)
    now = utc_now_iso()

    with db.connection() as conn:
        if jti:
            conn.execute(
                "UPDATE sessions SET revoked_at = ?, revoked_by = ?, revoke_reason = 'user_logout' WHERE jti = ?",
                (now, officer.id, jti),
            )
        record_audit_event(
            conn,
            action="auth.logout",
            actor_user_id=officer.id,
            actor_officer_id=officer.officer_id,
            actor_role=officer.role.value,
            severity="info",
            ip_address=get_client_ip(request),
            details={"jti": jti},
        )
    return {"status": "signed_out"}


@router.get("/me", response_model=OfficerProfile)
def get_me(officer: OfficerProfile = Depends(get_current_officer)) -> OfficerProfile:
    """Return the authenticated officer's profile, approval status, and permissions."""
    return officer
