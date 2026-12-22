"""Cryptographic helpers: password hashing (scrypt), hardened HS256 JWTs, CSRF tokens,
and local RS256 Google OAuth JWKS ID-token verification.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from typing import Any, Callable, Optional

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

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
        parts = stored_hash.split("$")
        if len(parts) != 6:
            return False
        _, n_s, r_s, p_s, salt_b64, hash_b64 = parts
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


# Precomputed dummy hash to equalize scrypt CPU cost when a login email does not exist.
DUMMY_PASSWORD_HASH = hash_password("dummy-timing-equalization-not-a-real-credential-2026")


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def constant_time_equals(a: Optional[str], b: Optional[str]) -> bool:
    if not a or not b:
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# ---------------------------------------------------------------------------
# Compact RFC 7519 HS256 JWT (stdlib hmac + base64url)
# ---------------------------------------------------------------------------

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not segment or not isinstance(segment, str):
        raise ValueError("Empty base64url segment")
    padding_str = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding_str)


def _is_int_claim(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


class JWTError(ValueError):
    """Raised when a JWT is malformed, expired, or has an invalid signature."""


def create_access_token(
    *,
    subject: str,
    role: str,
    jti: str,
    secret_key: str,
    expires_minutes: int = 60,
    issuer: str = "cyber-intel-ai",
    audience: str = "cyber-intel-ai-api",
    extra_claims: Optional[dict[str, Any]] = None,
) -> tuple[str, int]:
    now = int(time.time())
    exp = now + expires_minutes * 60
    header = {"alg": "HS256", "typ": "JWT"}
    payload: dict[str, Any] = {
        "sub": subject,
        "role": role,
        "jti": jti,
        "iss": issuer,
        "aud": audience,
        "iat": now,
        "nbf": now,
        "exp": exp,
    }
    if extra_claims:
        for k, v in extra_claims.items():
            if k not in ("sub", "jti", "iss", "aud", "iat", "nbf", "exp"):
                payload[k] = v

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    token = f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"
    return token, exp


def decode_access_token(
    token: str,
    secret_key: str,
    *,
    expected_issuer: Optional[str] = "cyber-intel-ai",
    expected_audience: Optional[str] = "cyber-intel-ai-api",
    clock_skew_seconds: int = 30,
) -> dict[str, Any]:
    if not isinstance(token, str):
        raise JWTError("Malformed token")
    parts = token.split(".")
    if len(parts) != 3:
        raise JWTError("Malformed token structure")

    header_b64, payload_b64, sig_b64 = parts

    # 1. Validate header algorithm and type BEFORE trusting signature/payload.
    try:
        header = json.loads(_b64url_decode(header_b64))
    except Exception as exc:
        raise JWTError("Invalid token header encoding") from exc

    if not isinstance(header, dict):
        raise JWTError("Invalid token header structure")
    if header.get("alg") != "HS256":
        raise JWTError("Unsupported signing algorithm")
    typ = header.get("typ")
    if typ is not None and typ != "JWT":
        raise JWTError("Unsupported token type")

    # 2. Verify HMAC-SHA256 signature in constant time.
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise JWTError("Invalid token signature encoding") from exc

    if not hmac.compare_digest(actual_sig, expected_sig):
        raise JWTError("Invalid token signature")

    # 3. Parse and validate claims strictly.
    try:
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception as exc:
        raise JWTError("Invalid token payload encoding") from exc

    if not isinstance(payload, dict):
        raise JWTError("Invalid token payload structure")

    now = int(time.time())
    exp = payload.get("exp")
    if not _is_int_claim(exp):
        raise JWTError("Missing or invalid token expiration claim")
    if int(exp) + clock_skew_seconds < now:
        raise JWTError("Token has expired")

    iat = payload.get("iat")
    if iat is not None:
        if not _is_int_claim(iat):
            raise JWTError("Invalid token issued-at claim")
        if int(iat) - clock_skew_seconds > now:
            raise JWTError("Token issued-at claim is in the future")

    nbf = payload.get("nbf")
    if nbf is not None:
        if not _is_int_claim(nbf):
            raise JWTError("Invalid token not-before claim")
        if int(nbf) - clock_skew_seconds > now:
            raise JWTError("Token is not yet valid")

    if expected_issuer is not None and payload.get("iss") != expected_issuer:
        raise JWTError("Invalid token issuer")
    if expected_audience is not None:
        aud = payload.get("aud")
        aud_ok = aud == expected_audience or (isinstance(aud, list) and expected_audience in aud)
        if not aud_ok:
            raise JWTError("Invalid token audience")

    sub = payload.get("sub")
    jti = payload.get("jti")
    if not isinstance(sub, str) or not sub.strip() or not isinstance(jti, str) or not jti.strip():
        raise JWTError("Token missing required subject or jti claim")

    return payload


# ---------------------------------------------------------------------------
# Local Google OAuth 2.0 ID-Token Verification via Cached RS256 JWKS
# ---------------------------------------------------------------------------

GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_VALID_ISSUERS = ("https://accounts.google.com", "accounts.google.com")

GoogleVerifierFn = Callable[[str, str], dict[str, Any]]
GoogleJWKSFetcherFn = Callable[[], dict[str, Any]]

_jwks_lock = threading.Lock()
_jwks_cache: dict[str, Any] = {"keys": [], "expires_at": 0.0}
_MAX_AGE_RE = re.compile(r"max-age=(\d+)", re.IGNORECASE)


def _default_fetch_google_jwks() -> dict[str, Any]:
    now = time.time()
    with _jwks_lock:
        if _jwks_cache["keys"] and now < float(_jwks_cache["expires_at"]):
            return {"keys": list(_jwks_cache["keys"])}

    try:
        resp = httpx.get(GOOGLE_JWKS_URL, timeout=8.0)
    except httpx.HTTPError as exc:
        raise ValueError(f"Unable to fetch Google OAuth JWKS certificates: {exc}") from exc

    if resp.status_code != 200:
        raise ValueError(f"Google OAuth JWKS endpoint returned HTTP {resp.status_code}")

    data = resp.json()
    keys = data.get("keys")
    if not isinstance(keys, list) or not keys:
        raise ValueError("Google OAuth JWKS payload is empty or malformed")

    ttl = 3600
    cache_control = resp.headers.get("cache-control", "")
    match = _MAX_AGE_RE.search(cache_control)
    if match:
        ttl = max(60, min(86400, int(match.group(1))))

    with _jwks_lock:
        _jwks_cache["keys"] = keys
        _jwks_cache["expires_at"] = time.time() + ttl

    return {"keys": keys}


def _rsa_public_key_from_jwk(jwk: dict[str, Any]) -> rsa.RSAPublicKey:
    if jwk.get("kty") != "RSA":
        raise ValueError("Unsupported Google JWK key type")
    n_bytes = _b64url_decode(str(jwk["n"]))
    e_bytes = _b64url_decode(str(jwk["e"]))
    n_int = int.from_bytes(n_bytes, "big")
    e_int = int.from_bytes(e_bytes, "big")
    return rsa.RSAPublicNumbers(e_int, n_int).public_key()


def verify_google_id_token(
    id_token: str,
    expected_client_id: str,
    *,
    jwks_fetcher: Optional[GoogleJWKSFetcherFn] = None,
    clock_skew_seconds: int = 60,
) -> dict[str, Any]:
    """Verify a Google OAuth 2.0 ID token locally via RS256 JWKS.

    Validates:
    - Header `alg == "RS256"` and matching `kid`
    - Cryptographic RS256 signature against Google's JWK public key
    - `iss` in Google's valid issuers
    - `aud` matches `expected_client_id`
    - `azp` (if present) matches `expected_client_id`
    - `exp` (required, numeric, unexpired) and `iat` (not in future)
    - Non-empty `sub`, valid `email`, and `email_verified == true`
    """
    if not expected_client_id:
        raise ValueError(
            "GOOGLE_OAUTH_CLIENT_ID is not configured on the server. "
            "Configure Google OAuth credentials in .env before enabling Google sign-in."
        )
    if not isinstance(id_token, str):
        raise ValueError("Malformed Google ID token")
    parts = id_token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed Google ID token structure")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
        claims = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(sig_b64)
    except Exception as exc:
        raise ValueError("Invalid Google ID token encoding") from exc

    if not isinstance(header, dict) or header.get("alg") != "RS256":
        raise ValueError("Google ID token must use RS256 algorithm")
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        raise ValueError("Google ID token missing key id (kid)")
    if not isinstance(claims, dict):
        raise ValueError("Invalid Google ID token claims")

    fetcher = jwks_fetcher or _default_fetch_google_jwks
    jwks = fetcher()
    jwk = next((k for k in jwks.get("keys", []) if k.get("kid") == kid), None)

    # Refresh cache once on unknown kid (Google key rotation)
    if jwk is None and jwks_fetcher is None:
        with _jwks_lock:
            _jwks_cache["expires_at"] = 0.0
        jwks = fetcher()
        jwk = next((k for k in jwks.get("keys", []) if k.get("kid") == kid), None)

    if jwk is None:
        raise ValueError("Unable to find matching Google signing key for token kid")

    try:
        pub_key = _rsa_public_key_from_jwk(jwk)
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        pub_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, ValueError, KeyError) as exc:
        raise ValueError("Invalid Google ID token signature") from exc

    # Claim validation
    iss = claims.get("iss")
    if iss not in GOOGLE_VALID_ISSUERS:
        raise ValueError("Invalid Google ID token issuer")

    aud = claims.get("aud")
    if aud != expected_client_id:
        raise ValueError("Google token audience mismatch")

    azp = claims.get("azp")
    if azp is not None and azp != expected_client_id:
        raise ValueError("Google token authorized party (azp) mismatch")

    now = int(time.time())
    exp = claims.get("exp")
    if not _is_int_claim(exp):
        raise ValueError("Google ID token missing valid expiration claim")
    if int(exp) + clock_skew_seconds < now:
        raise ValueError("Google ID token has expired")

    iat = claims.get("iat")
    if iat is not None:
        if not _is_int_claim(iat):
            raise ValueError("Google ID token has invalid issued-at claim")
        if int(iat) - clock_skew_seconds > now:
            raise ValueError("Google ID token issued-at claim is in the future")

    sub = claims.get("sub")
    email = claims.get("email")
    if not isinstance(sub, str) or not sub.strip():
        raise ValueError("Google ID token missing subject (sub)")
    if not isinstance(email, str) or "@" not in email:
        raise ValueError("Google ID token missing valid email")
    if str(claims.get("email_verified")).lower() != "true":
        raise ValueError("Google account email is not verified")

    return {
        "sub": sub.strip(),
        "email": email.strip().lower(),
        "name": str(claims.get("name") or email.split("@")[0]).strip(),
    }
