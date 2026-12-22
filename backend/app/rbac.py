"""Role-Based Access Control (RBAC), dual-mode cookie/Bearer auth, CSRF, and origin guards."""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlparse

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.audit import record_audit_event
from app.models import (
    ALL_PERMISSIONS,
    AccountStatus,
    ApprovalStatus,
    OfficerProfile,
    ROLE_RANK,
    Role,
)
from app.security import JWTError, constant_time_equals, decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)
_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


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


def _is_trusted_proxy(client_ip: str, trusted_cidrs: tuple[str, ...]) -> bool:
    if not trusted_cidrs:
        return False
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    for cidr in trusted_cidrs:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def get_client_ip(request: Request) -> str:
    """Return client IP, trusting X-Forwarded-For ONLY from configured trusted proxies."""
    peer_ip = request.client.host if request.client else "unknown"
    settings = request.app.state.settings
    if _is_trusted_proxy(peer_ip, settings.trusted_proxy_cidrs):
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            candidate = forwarded.split(",")[0].strip()
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                pass
    return peer_ip


def _normalize_origin(raw: str) -> str:
    parsed = urlparse((raw or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def validate_request_origin(request: Request, *, require_present: bool = False) -> None:
    """Strict Origin / Referer validation against same-origin and CORS_ORIGINS."""
    settings = request.app.state.settings
    raw_origin = request.headers.get("origin")
    raw_referer = request.headers.get("referer")

    candidate = ""
    if raw_origin:
        candidate = _normalize_origin(raw_origin)
    elif raw_referer:
        candidate = _normalize_origin(raw_referer)

    if not candidate:
        if require_present:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Missing Origin or Referer header on cookie-authenticated request.",
            )
        return

    same_origin = _normalize_origin(f"{request.url.scheme}://{request.url.netloc}")
    allowed = {_normalize_origin(o) for o in settings.cors_origins if o != "*"}
    if same_origin:
        allowed.add(same_origin)

    if candidate not in allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cross-origin request rejected by Origin policy.",
        )


def _extract_auth_token(request: Request, creds: HTTPAuthorizationCredentials | None) -> tuple[str, str]:
    """Extract JWT from either Authorization: Bearer or HttpOnly session cookie.

    Returns `(token, method)` where method is `'bearer'` or `'cookie'`.
    Never silently falls back to cookie if an explicit Authorization header is malformed.
    """
    settings = request.app.state.settings
    raw_auth = request.headers.get("authorization")
    if raw_auth is not None:
        if creds is None or creds.scheme.lower() != "bearer" or not creds.credentials:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Malformed Authorization header; expected Bearer token.",
            )
        return creds.credentials, "bearer"

    cookie_token = request.cookies.get(settings.session_cookie_name)
    if cookie_token:
        return cookie_token, "cookie"

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required.",
    )


def get_current_officer(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> OfficerProfile:
    settings = request.app.state.settings
    db = request.app.state.db

    token, auth_method = _extract_auth_token(request, creds)

    # For cookie-authenticated state-changing requests, enforce Origin + double-submit CSRF.
    if auth_method == "cookie" and request.method.upper() in _UNSAFE_METHODS:
        validate_request_origin(request, require_present=True)
        csrf_cookie = request.cookies.get(settings.csrf_cookie_name)
        csrf_header = request.headers.get(settings.csrf_header_name)
        if not constant_time_equals(csrf_cookie, csrf_header):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF verification failed: missing or invalid X-CSRF-Token header.",
            )

    try:
        payload = decode_access_token(
            token,
            settings.jwt_secret_key,
            expected_issuer=settings.jwt_issuer,
            expected_audience=settings.jwt_audience,
        )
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

    officer = row_to_officer_profile(officer_row)
    if officer.account_status in (AccountStatus.SUSPENDED, AccountStatus.REJECTED):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Account is {officer.account_status.value}. Access revoked.",
        )

    request.state.current_jti = jti
    request.state.auth_method = auth_method
    return officer


def require_approved_officer(
    request: Request,
    officer: OfficerProfile = Depends(get_current_officer),
) -> OfficerProfile:
    """Enforce Admin approval, Officer ID, and completed mandatory password rotation."""
    if officer.must_rotate_password:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Mandatory password rotation required before accessing platform resources. "
                "Call POST /api/v1/auth/rotate-password."
            ),
        )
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


def assert_can_manage_target(actor: OfficerProfile, target_role: Role, action_desc: str) -> None:
    """Enforce strict role hierarchy so admins cannot modify peers or super_admins."""
    if actor.role == Role.SUPER_ADMIN:
        return
    if ROLE_RANK[target_role] >= ROLE_RANK[actor.role]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Insufficient rank to {action_desc} an officer with role '{target_role.value}'."
            ),
        )


def validate_custom_permissions(actor: OfficerProfile, perms: list[str]) -> list[str]:
    """Validate custom permissions against ALL_PERMISSIONS allowlist and actor's scope."""
    cleaned = sorted({p.strip() for p in perms if isinstance(p, str) and p.strip()})
    unknown = [p for p in cleaned if p not in ALL_PERMISSIONS]
    if unknown:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown permission(s) rejected: {', '.join(unknown)}.",
        )
    if actor.role != Role.SUPER_ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only a Super Admin can assign custom permissions.",
        )
    return cleaned
