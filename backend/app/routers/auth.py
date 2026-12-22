"""Authentication endpoints: registration, login, Google OAuth (pending-gated),
mandatory password rotation, CSRF helper, and session logout.

Supports dual-mode authentication:
- Browser clients: HttpOnly, SameSite=Lax (`Secure` in staging/prod) session cookie
  paired with double-submit CSRF cookie (`cia_csrf`) + `X-CSRF-Token` header.
- CLI & automated API clients: `Authorization: Bearer <token>` header (no cookie required).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status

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
from app.rbac import (
    get_client_ip,
    get_current_officer,
    row_to_officer_profile,
    validate_request_origin,
)
from app.security import (
    DUMMY_PASSWORD_HASH,
    create_access_token,
    generate_csrf_token,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _set_auth_cookies(response: Response, request: Request, token: str, csrf_token: str) -> None:
    cfg = request.app.state.settings
    max_age = cfg.jwt_expire_minutes * 60
    domain = cfg.cookie_domain or None
    response.set_cookie(
        key=cfg.session_cookie_name,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=bool(cfg.cookie_secure),
        samesite=cfg.cookie_samesite,
        path="/",
        domain=domain,
    )
    response.set_cookie(
        key=cfg.csrf_cookie_name,
        value=csrf_token,
        max_age=max_age,
        httponly=False,
        secure=bool(cfg.cookie_secure),
        samesite=cfg.cookie_samesite,
        path="/",
        domain=domain,
    )


def _clear_auth_cookies(response: Response, request: Request) -> None:
    cfg = request.app.state.settings
    domain = cfg.cookie_domain or None
    for name in (cfg.session_cookie_name, cfg.csrf_cookie_name):
        response.delete_cookie(
            key=name,
            path="/",
            domain=domain,
            secure=bool(cfg.cookie_secure),
            samesite=cfg.cookie_samesite,
        )


def _issue_session_token(
    request: Request, response: Response, conn, officer_row
) -> AuthTokenResponse:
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
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        extra_claims={
            "officer_id": officer_row["officer_id"],
            "status": officer_row["account_status"],
        },
    )
    csrf_token = generate_csrf_token()
    _set_auth_cookies(response, request, token, csrf_token)

    return AuthTokenResponse(
        access_token=token,
        expires_in_seconds=settings.jwt_expire_minutes * 60,
        officer=row_to_officer_profile(updated_row),
    )


def _check_login_lockout(conn, email: str) -> None:
    row = conn.execute(
        "SELECT failed_count, locked_until FROM login_attempts WHERE email = ?",
        (email,),
    ).fetchone()
    if not row or not row["locked_until"]:
        return
    raw_locked = row["locked_until"]
    locked_until = raw_locked if isinstance(raw_locked, datetime) else datetime.fromisoformat(str(raw_locked))
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    if locked_until > datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Account temporarily locked due to repeated failed login attempts. Try again later.",
        )


def _record_failed_login(conn, email: str, max_attempts: int, lockout_minutes: int) -> None:
    now_dt = datetime.now(timezone.utc).replace(microsecond=0)
    row = conn.execute(
        "SELECT failed_count, locked_until FROM login_attempts WHERE email = ?",
        (email,),
    ).fetchone()
    count = int(row["failed_count"]) + 1 if row else 1
    if row and row["locked_until"]:
        raw_prev = row["locked_until"]
        prev_lock = raw_prev if isinstance(raw_prev, datetime) else datetime.fromisoformat(str(raw_prev))
        if prev_lock.tzinfo is None:
            prev_lock = prev_lock.replace(tzinfo=timezone.utc)
        if prev_lock <= now_dt:
            count = 1

    locked_until_str = None
    if count >= max_attempts:
        locked_until_str = (now_dt + timedelta(minutes=lockout_minutes)).isoformat()

    conn.execute(
        """
        INSERT INTO login_attempts (email, failed_count, locked_until, last_failed_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(email) DO UPDATE SET
            failed_count = excluded.failed_count,
            locked_until = excluded.locked_until,
            last_failed_at = excluded.last_failed_at
        """,
        (email, count, locked_until_str, now_dt.isoformat()),
    )


def _clear_failed_logins(conn, email: str) -> None:
    conn.execute("DELETE FROM login_attempts WHERE email = ?", (email,))


@router.get("/csrf")
def get_csrf_token(request: Request, response: Response) -> dict[str, str]:
    """Issue or refresh the non-HttpOnly CSRF token cookie for browser sessions."""
    cfg = request.app.state.settings
    token = request.cookies.get(cfg.csrf_cookie_name) or generate_csrf_token()
    response.set_cookie(
        key=cfg.csrf_cookie_name,
        value=token,
        max_age=cfg.jwt_expire_minutes * 60,
        httponly=False,
        secure=bool(cfg.cookie_secure),
        samesite=cfg.cookie_samesite,
        path="/",
        domain=cfg.cookie_domain or None,
    )
    return {"csrf_token": token}


@router.post("/register", response_model=OfficerProfile, status_code=status.HTTP_201_CREATED)
def register_officer(payload: OfficerRegisterRequest, request: Request) -> OfficerProfile:
    """Create a pending officer registration (never auto-approves or issues an Officer ID)."""
    validate_request_origin(request, require_present=False)
    db = request.app.state.db
    ip = get_client_ip(request)
    now = utc_now_iso()
    user_id = str(uuid.uuid4())

    with db.connection() as conn:
        existing = conn.execute(
            "SELECT id FROM officers WHERE email = ?", (payload.email,)
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="An account with this official email already exists.",
            )

        bool_false = db.bool_val(False)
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
def google_oauth_signin(
    payload: GoogleOAuthRequest, request: Request, response: Response
) -> AuthTokenResponse:
    """Authenticate via Google OAuth 2.0 ID token (strictly pending-gated for new officers).

    Security guarantees:
    - Local RS256 JWKS verification (iss, aud, azp, exp, iat, sub, email_verified).
    - NEVER auto-links a Google sign-in onto an existing local account by email alone.
    - Blocks BOTH suspended and rejected accounts.
    """
    validate_request_origin(request, require_present=False)
    settings = request.app.state.settings
    db = request.app.state.db
    verifier = request.app.state.google_verifier
    ip = get_client_ip(request)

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
            conn.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    now = utc_now_iso()
    with db.connection() as conn:
        # Match by immutable Google subject FIRST.
        row = conn.execute(
            "SELECT * FROM officers WHERE external_auth_sub = ?",
            (claims["sub"],),
        ).fetchone()

        if row is None:
            # Never auto-link by email onto an existing local or differently-linked account.
            email_conflict = conn.execute(
                "SELECT id, officer_id, auth_provider, external_auth_sub FROM officers WHERE email = ?",
                (claims["email"],),
            ).fetchone()
            if email_conflict is not None:
                record_audit_event(
                    conn,
                    action="auth.oauth_link_blocked",
                    actor_user_id=email_conflict["id"],
                    actor_officer_id=email_conflict["officer_id"],
                    severity="security_alert",
                    ip_address=ip,
                    details={
                        "email": claims["email"],
                        "existing_provider": email_conflict["auth_provider"],
                    },
                )
                conn.commit()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        "An account with this email already exists under a different "
                        "authentication method. Automatic OAuth linking is disabled."
                    ),
                )

            user_id = str(uuid.uuid4())
            bool_false = db.bool_val(False)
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
        elif row["account_status"] in (
            AccountStatus.SUSPENDED.value,
            AccountStatus.REJECTED.value,
        ):
            record_audit_event(
                conn,
                action=f"auth.{row['account_status']}_login_blocked",
                actor_user_id=row["id"],
                actor_officer_id=row["officer_id"],
                actor_role=row["role"],
                severity="security_alert",
                ip_address=ip,
                details={"provider": "google"},
            )
            conn.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Account is {row['account_status']}. Contact your administrator.",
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
        return _issue_session_token(request, response, conn, row)


@router.post("/login", response_model=AuthTokenResponse)
def login_officer(
    payload: LoginRequest, request: Request, response: Response
) -> AuthTokenResponse:
    """Authenticate an officer with official email and password."""
    validate_request_origin(request, require_present=False)
    settings = request.app.state.settings
    db = request.app.state.db
    ip = get_client_ip(request)

    with db.connection() as conn:
        _check_login_lockout(conn, payload.email)

        row = conn.execute(
            "SELECT * FROM officers WHERE email = ?", (payload.email,)
        ).fetchone()
        stored_hash = row["password_hash"] if row and row["password_hash"] else DUMMY_PASSWORD_HASH
        pwd_ok = verify_password(payload.password, stored_hash)

        if not row or not row["password_hash"] or not pwd_ok:
            _record_failed_login(
                conn,
                payload.email,
                settings.auth_max_failed_attempts,
                settings.auth_lockout_minutes,
            )
            record_audit_event(
                conn,
                action="auth.login_failed",
                actor_user_id=row["id"] if row else None,
                actor_officer_id=row["officer_id"] if row else None,
                severity="warning",
                ip_address=ip,
                details={"email": payload.email},
            )
            conn.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password.",
            )

        if row["account_status"] in (
            AccountStatus.SUSPENDED.value,
            AccountStatus.REJECTED.value,
        ):
            record_audit_event(
                conn,
                action=f"auth.{row['account_status']}_login_blocked",
                actor_user_id=row["id"],
                actor_officer_id=row["officer_id"],
                actor_role=row["role"],
                severity="security_alert",
                ip_address=ip,
                details={"email": payload.email},
            )
            conn.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Account is {row['account_status']}. Contact your administrator.",
            )

        _clear_failed_logins(conn, payload.email)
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
        return _issue_session_token(request, response, conn, row)


@router.post("/rotate-password", response_model=AuthTokenResponse)
def rotate_password(
    payload: RotatePasswordRequest,
    request: Request,
    response: Response,
    officer: OfficerProfile = Depends(get_current_officer),
) -> AuthTokenResponse:
    """Rotate password, clear must_rotate_password, revoke old sessions, and issue a fresh session."""
    if payload.current_password == payload.new_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must differ from current password.",
        )

    db = request.app.state.db
    now = utc_now_iso()

    with db.connection() as conn:
        row = conn.execute("SELECT * FROM officers WHERE id = ?", (officer.id,)).fetchone()
        if not row or not verify_password(payload.current_password, row["password_hash"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Current password is incorrect.",
            )

        conn.execute(
            "UPDATE officers SET password_hash = ?, must_rotate_password = ?, updated_at = ? WHERE id = ?",
            (hash_password(payload.new_password), db.bool_val(False), now, officer.id),
        )
        # Revoke all prior sessions on password rotation (session fixation protection).
        revoked = conn.execute(
            """
            UPDATE sessions
            SET revoked_at = ?, revoked_by = ?, revoke_reason = 'password_rotated'
            WHERE user_id = ? AND revoked_at IS NULL
            """,
            (now, officer.id, officer.id),
        ).rowcount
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
            details={"sessions_revoked": revoked, "cleared_mandatory_rotation": True},
        )
        updated_row = conn.execute("SELECT * FROM officers WHERE id = ?", (officer.id,)).fetchone()
        return _issue_session_token(request, response, conn, updated_row)


@router.post("/logout")
def logout_officer(
    request: Request,
    response: Response,
    officer: OfficerProfile = Depends(get_current_officer),
) -> dict[str, str]:
    """Revoke the current session immediately and clear browser auth cookies."""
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
    _clear_auth_cookies(response, request)
    return {"status": "signed_out"}


@router.get("/me", response_model=OfficerProfile)
def get_me(officer: OfficerProfile = Depends(get_current_officer)) -> OfficerProfile:
    """Return the authenticated officer's profile, approval status, and permissions."""
    return officer
