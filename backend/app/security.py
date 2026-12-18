"""Cryptographic helpers: password hashing (scrypt), HS256 JWTs, and Google OAuth verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Callable, Optional

import httpx


# ---------------------------------------------------------------------------
# Password Hashing (stdlib hashlib.scrypt — memory-hard, zero native deps)
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return f"scrypt$16384$8$1${base64.b64encode(salt).decode()}${base64.b64encode(derived).decode()}"


def verify_password(password: str, stored_hash: Optional[str]) -> bool:
    if not stored_hash or not stored_hash.startswith("scrypt$"):
        return False
    try:
        _, n_s, r_s, p_s, salt_b64, hash_b64 = stored_hash.split("$")
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Compact RFC 7519 HS256 JWT (stdlib hmac + base64url)
# ---------------------------------------------------------------------------

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


class JWTError(ValueError):
    """Raised when a JWT is malformed, expired, or has an invalid signature."""


def create_access_token(
    *,
    subject: str,
    role: str,
    jti: str,
    secret_key: str,
    expires_minutes: int = 60,
    extra_claims: Optional[dict[str, Any]] = None,
) -> tuple[str, int]:
    now = int(time.time())
    exp = now + expires_minutes * 60
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": subject,
        "role": role,
        "jti": jti,
        "iat": now,
        "exp": exp,
    }
    if extra_claims:
        payload.update(extra_claims)

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    token = f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"
    return token, exp


def decode_access_token(token: str, secret_key: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise JWTError("Malformed token structure")

    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise JWTError("Invalid token signature encoding") from exc

    if not hmac.compare_digest(actual_sig, expected_sig):
        raise JWTError("Invalid token signature")

    try:
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception as exc:
        raise JWTError("Invalid token payload encoding") from exc

    if header.get("alg") != "HS256":
        raise JWTError("Unsupported signing algorithm")

    if int(payload.get("exp", 0)) < int(time.time()):
        raise JWTError("Token has expired")

    return payload


# ---------------------------------------------------------------------------
# Google OAuth ID-Token Verification Adapter
# ---------------------------------------------------------------------------

GoogleVerifierFn = Callable[[str, str], dict[str, Any]]


def verify_google_id_token(id_token: str, expected_client_id: str) -> dict[str, Any]:
    """Verify a Google OAuth 2.0 ID token using Google's tokeninfo endpoint.

    Returns dict with keys: sub, email, email_verified, name.
    Raises ValueError on invalid token or audience mismatch.
    """
    if not expected_client_id:
        raise ValueError(
            "GOOGLE_OAUTH_CLIENT_ID is not configured on the server. "
            "Configure Google OAuth credentials in .env before enabling Google sign-in."
        )
    try:
        resp = httpx.get(
            "https://oauth2.googleapis.com/tokeninfo",
            params={"id_token": id_token},
            timeout=8.0,
        )
    except httpx.HTTPError as exc:
        raise ValueError(f"Unable to reach Google token verification endpoint: {exc}") from exc

    if resp.status_code != 200:
        raise ValueError("Invalid or expired Google ID token")

    claims = resp.json()
    if claims.get("aud") != expected_client_id:
        raise ValueError("Google token audience mismatch")
    if str(claims.get("email_verified")).lower() != "true":
        raise ValueError("Google account email is not verified")

    return {
        "sub": str(claims["sub"]),
        "email": str(claims["email"]).strip().lower(),
        "name": str(claims.get("name") or claims["email"].split("@")[0]),
    }
