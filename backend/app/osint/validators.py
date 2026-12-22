"""Strict validation and canonical normalization for all supported OSINT identifier types."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._\-]{2,64}$")
PHONE_CHARS_RE = re.compile(r"^\+?[0-9\s\-().]{6,25}$")


def normalize_identifier(identifier_type: str, raw_value: str) -> str:
    """Validate and canonically normalize an investigation target identifier.

    Raises ValueError on malformed or unsafe inputs (e.g., private IPs, invalid schemes).
    """
    t = (identifier_type or "").strip().lower()
    val = (raw_value or "").strip()
    if not val:
        raise ValueError("Target identifier cannot be empty.")

    if t == "domain":
        if "://" in val:
            val = (urlparse(val).hostname or "").strip()
        val = val.lower().rstrip(".")
        if not DOMAIN_RE.match(val):
            raise ValueError(f"Invalid domain name: '{raw_value}'.")
        if val in ("localhost",) or val.endswith((".local", ".internal", ".localhost")):
            raise ValueError(f"Internal/local domain '{val}' is not permitted.")
        return val

    if t == "ip_address":
        try:
            ip_obj = ipaddress.ip_address(val)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address: '{raw_value}'.") from exc
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError(f"Non-public IP address '{ip_obj}' is blocked by egress policy.")
        return str(ip_obj)

    if t == "email":
        cleaned = val.lower()
        if ".." in cleaned or not EMAIL_RE.match(cleaned):
            raise ValueError(f"Invalid email address: '{raw_value}'.")
        return cleaned

    if t == "username":
        cleaned = val.lstrip("@")
        if not USERNAME_RE.match(cleaned):
            raise ValueError(
                f"Invalid username '{raw_value}'. Expected 2–64 chars (letters, digits, ., _, -)."
            )
        return cleaned

    if t == "phone":
        if not PHONE_CHARS_RE.match(val):
            raise ValueError(f"Invalid phone number format: '{raw_value}'.")
        try:
            import phonenumbers

            parsed = phonenumbers.parse(val, None if val.startswith("+") else "IN")
            if not phonenumbers.is_possible_number(parsed):
                raise ValueError(f"Phone number is not possible under ITU-T E.164: '{raw_value}'.")
            return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        except ImportError:
            digits = re.sub(r"[^\d+]", "", val)
            if not digits.startswith("+"):
                digits = "+" + digits
            return digits

    if t in ("social_url", "web_url", "url"):
        candidate = val if "://" in val else f"https://{val}"
        parsed = urlparse(candidate)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid HTTP/HTTPS URL: '{raw_value}'.")
        if parsed.username or parsed.password:
            raise ValueError("Embedded credentials in URLs are not permitted.")
        return candidate

    return val
