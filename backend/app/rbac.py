"""Role-Based Access Control (RBAC) and session verification dependencies."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Callable

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.audit import record_audit_event
from app.models import AccountStatus, ApprovalStatus, OfficerProfile, Role
from app.security import JWTError, decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)


def _row_val(row: Any, key: str, default: Any = None) -> Any:
    try:
        return row[key]
    except (KeyError, IndexError):
        return default


def row_to_officer_profile(row: Any) -> OfficerProfile:
    created = _row_val(row, "created_at")
    approved_at = _row_val(row, "approved_at")
    last_login = _row_val(row, "last_login_at")
    return OfficerProfile(
        id=str(row["id"]),
        officer_id=row["officer_id"],
        full_name=row["full_name"],
        email=row["email"],
        phone=row["phone"],
        phone_verified=bool(row["phone_verified"]),
        auth_provider=row["auth_provider"],
        role=Role(row["role"]),
        department=row["department"],
        designation=row["designation"],
        jurisdiction=row["jurisdiction"],
        cyber_cell_id=_row_val(row, "cyber_cell_id"),
        permissions=json.loads(row["permissions_json"] or "[]"),
        account_status=AccountStatus(row["account_status"]),
        approval_status=ApprovalStatus(row["approval_status"]),
        approved_by=row["approved_by"],
        approved_at=approved_at.isoformat() if isinstance(approved_at, datetime) else approved_at,
        rejection_reason=row["rejection_reason"],
        must_rotate_password=bool(_row_val(row, "must_rotate_password", False)),
        created_at=created.isoformat() if isinstance(created, datetime) else str(created),
        last_login_at=last_login.isoformat() if isinstance(last_login, datetime) else last_login,
    )


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def get_current_officer(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> OfficerProfile:
    if creds is None or not creds.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    settings = request.app.state.settings
    db = request.app.state.db

    try:
        payload = decode_access_token(creds.credentials, settings.jwt_secret_key)
    except JWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired token: {exc}",
        ) from exc

    user_id = payload.get("sub")
    jti = payload.get("jti")
    if not user_id or not jti:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed authentication token.",
        )

    with db.connection() as conn:
        session = conn.execute(
            "SELECT * FROM sessions WHERE jti = ? AND user_id = ?",
            (jti, user_id),
        ).fetchone()
        if not session or session["revoked_at"] is not None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked or expired. Please sign in again.",
            )

        raw_exp = session["expires_at"]
        exp_dt = raw_exp if isinstance(raw_exp, datetime) else datetime.fromisoformat(str(raw_exp))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if exp_dt < datetime.now(timezone.utc):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session expired.",
            )

        officer_row = conn.execute(
            "SELECT * FROM officers WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not officer_row:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Officer account not found.",
            )

    request.state.current_jti = jti
    return row_to_officer_profile(officer_row)


def require_approved_officer(
    request: Request,
    officer: OfficerProfile = Depends(get_current_officer),
) -> OfficerProfile:
    if officer.account_status != AccountStatus.APPROVED or not officer.officer_id:
        db = request.app.state.db
        with db.connection() as conn:
            record_audit_event(
                conn,
                action="auth.unauthorized_access_blocked",
                actor_user_id=officer.id,
                actor_officer_id=officer.officer_id,
                actor_role=officer.role.value,
                severity="security_alert",
                target_type="endpoint",
                target_id=str(request.url.path),
                ip_address=get_client_ip(request),
                details={"account_status": officer.account_status.value},
            )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Access denied: account status is '{officer.account_status.value}'. "
                "Admin approval and an assigned Officer ID are required."
            ),
        )
    return officer


def require_permission(permission: str) -> Callable[[Request, OfficerProfile], OfficerProfile]:
    def _checker(
        request: Request,
        officer: OfficerProfile = Depends(require_approved_officer),
    ) -> OfficerProfile:
        if permission not in officer.permissions:
            db = request.app.state.db
            with db.connection() as conn:
                record_audit_event(
                    conn,
                    action="rbac.permission_denied",
                    actor_user_id=officer.id,
                    actor_officer_id=officer.officer_id,
                    actor_role=officer.role.value,
                    severity="security_alert",
                    target_type="permission",
                    target_id=permission,
                    ip_address=get_client_ip(request),
                    details={"path": str(request.url.path)},
                )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions: '{permission}' required.",
            )
        return officer

    return _checker
