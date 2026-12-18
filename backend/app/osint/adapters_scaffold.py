"""Modular OSINT Adapters for Modules A (Phone), C (Username), F (Social), G (Web), H (Threat).

Each adapter strictly enforces:
- No fabricated results.
- Explicit `not_configured` status when an optional provider API key is not set server-side.
- Strict legal & ethical boundaries (no KYC/CDR/live location, no login/CAPTCHA bypass,
  no SSRF against private/loopback networks).
- Explicit false-positive guardrails (never confirming identity from handle/email/phone similarity alone).
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import quote, urlparse

import httpx

from app.config import Settings
from app.models import DataStatus
from app.osint.base import (
    OSINTAdapter,
    OSINTFinding,
    safe_get_json,
    safe_get_text,
    status_from_outcome,
)

E164_RE = re.compile(r"^\+[1-9]\d{6,14}$")
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

COUNTRY_PREFIX_MAP = {
    "+91": "India",
    "+1": "United States / Canada (NANP)",
    "+44": "United Kingdom",
    "+971": "United Arab Emirates",
    "+65": "Singapore",
    "+61": "Australia",
    "+49": "Germany",
    "+33": "France",
    "+81": "Japan",
    "+82": "South Korea",
    "+86": "China",
    "+60": "Malaysia",
    "+62": "Indonesia",
    "+63": "Philippines",
    "+66": "Thailand",
    "+84": "Vietnam",
    "+92": "Pakistan",
    "+880": "Bangladesh",
    "+94": "Sri Lanka",
    "+977": "Nepal",
    "+975": "Bhutan",
    "+960": "Maldives",
    "+966": "Saudi Arabia",
    "+974": "Qatar",
    "+968": "Oman",
    "+965": "Kuwait",
    "+973": "Bahrain",
    "+31": "Netherlands",
    "+34": "Spain",
    "+39": "Italy",
    "+41": "Switzerland",
    "+46": "Sweden",
    "+55": "Brazil",
    "+52": "Mexico",
    "+27": "South Africa",
    "+234": "Nigeria",
    "+254": "Kenya",
    "+64": "New Zealand",
    "+353": "Ireland",
    "+7": "Russia / Kazakhstan",
}

KNOWN_SOCIAL_PLATFORMS = {
    "github.com": "GitHub",
    "gitlab.com": "GitLab",
    "x.com": "X (Twitter)",
    "twitter.com": "X (Twitter)",
    "instagram.com": "Instagram",
    "linkedin.com": "LinkedIn",
    "youtube.com": "YouTube",
    "reddit.com": "Reddit",
    "facebook.com": "Facebook",
    "t.me": "Telegram",
}


def _is_safe_public_web_host(host: str) -> bool:
    """Prevent SSRF by rejecting loopback, private, link-local, or internal hosts."""
    h = (host or "").strip().lower().rstrip(".")
    if not h or h in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or h.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        ip_obj = ipaddress.ip_address(h)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return False
        return True
    except ValueError:
        return "." in h and bool(re.match(r"^(?!-)[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$", h))


class PhoneOSINTAdapter(OSINTAdapter):
    module_name = "phone"
    display_name = "Phone Intelligence"
    implementation_status = "adapter_ready"
    requires_api_key = ["Optional carrier/numbering API (e.g. Numverify / AbstractAPI)"]
    free_tier_notes = (
        "E.164 format validation and ITU-T country-code identification run locally with zero cost. "
        "Carrier/scam-reference lookups plug in via server-side carrier API keys."
    )
    compliance_notice = (
        "Never retrieves telecom subscriber KYC, private call detail records (CDRs), "
        "or live device location."
    )

    def run(
        self, target: str, http_client: httpx.Client, settings: Settings
    ) -> list[OSINTFinding]:
        cleaned = re.sub(r"[\s\-()]", "", target.strip())
        if not E164_RE.match(cleaned):
            raise ValueError(
                f"Invalid E.164 phone format: '{target}'. Use international format e.g. +919800000000."
            )
        country = "Unknown / Other ITU Region"
        matched_prefix = ""
        for prefix in sorted(COUNTRY_PREFIX_MAP.keys(), key=len, reverse=True):
            if cleaned.startswith(prefix):
                country = COUNTRY_PREFIX_MAP[prefix]
                matched_prefix = prefix
                break

        numbering_note = "Standard ITU-T E.164 international format"
        if matched_prefix == "+91" and len(cleaned) == 13 and cleaned[3] in "6789":
            numbering_note = "Matches India 10-digit mobile numbering plan (+91 6xxx–9xxx); subscriber identity NOT inferred"

        return [
            OSINTFinding(
                module=self.module_name,
                category="phone_numbering_metadata",
                source_name="ITU-T E.164 Local Numbering Validator",
                source_url="https://www.itu.int/rec/T-REC-E.164",
                data_status=DataStatus.FOUND,
                confidence="high",
                summary=f"Valid E.164 number format ({len(cleaned) - 1} digits); ITU country prefix: {country}.",
                data={
                    "normalized_e164": cleaned,
                    "country_prefix": matched_prefix or None,
                    "country_region": country,
                    "digit_count": len(cleaned) - 1,
                    "numbering_plan_note": numbering_note,
                    "compliance_notice": self.compliance_notice,
                },
            ),
            OSINTFinding(
                module=self.module_name,
                category="carrier_and_scam_references",
                source_name="Modular Carrier & Public Scam Reference Adapter",
                source_url="https://www.itu.int/rec/T-REC-E.164",
                data_status=DataStatus.NOT_CONFIGURED,
                confidence="informational",
                summary=(
                    "External carrier/public scam-reference provider not configured. "
                    "Attach an authorised numbering API adapter server-side to enable."
                ),
                data={"adapter_status": "ready_for_provider_key"},
            ),
        ]


class UsernameOSINTAdapter(OSINTAdapter):
    module_name = "username"
    display_name = "Username Intelligence"
    implementation_status = "live"
    requires_api_key: list[str] = []
    free_tier_notes = (
        "Queries zero-credential official public JSON APIs (GitHub Public Users API and GitLab Public Users API). "
        "All matches are classified strictly as unverified indicators."
    )
    compliance_notice = (
        "Never bypasses login walls, privacy settings, or CAPTCHAs. "
        "Handle reuse across platforms NEVER confirms the same individual."
    )

    def run(
        self, target: str, http_client: httpx.Client, settings: Settings
    ) -> list[OSINTFinding]:
        handle = target.strip().lstrip("@")
        if not re.match(r"^[A-Za-z0-9._-]{2,64}$", handle):
            raise ValueError(f"Invalid username format: '{target}'")
        timeout = settings.osint_http_timeout_seconds
        return [
            self._query_github(handle, http_client, timeout),
            self._query_gitlab(handle, http_client, timeout),
        ]

    def _query_github(self, handle: str, http_client: httpx.Client, timeout: float) -> OSINTFinding:
        api_url = f"https://api.github.com/users/{quote(handle)}"
        outcome, payload, err = safe_get_json(
            http_client,
            api_url,
            headers={"Accept": "application/vnd.github+json"},
            timeout=timeout,
        )
        if outcome == "not_found":
            return OSINTFinding(
                module=self.module_name,
                category="username_public_profile",
                source_name="GitHub Public Users API",
                source_url=api_url,
                data_status=DataStatus.NOT_FOUND,
                confidence="medium",
                summary=f"No public GitHub account found for handle '{handle}'.",
                data={"platform": "GitHub", "username": handle},
            )
        if outcome != "ok" or not isinstance(payload, dict):
            return OSINTFinding(
                module=self.module_name,
                category="username_public_profile",
                source_name="GitHub Public Users API",
                source_url=api_url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=f"GitHub public username lookup unavailable: {err or 'invalid schema'}",
                data={"platform": "GitHub", "username": handle, "error": err} if err else {"platform": "GitHub"},
            )

        profile_url = str(payload.get("html_url") or f"https://github.com/{handle}")
        return OSINTFinding(
            module=self.module_name,
            category="username_public_profile",
            source_name="GitHub Public Users API",
            source_url=profile_url,
            data_status=DataStatus.FOUND,
            confidence="low",
            summary=(
                f"Public GitHub profile exists for handle '{payload.get('login', handle)}' "
                "(unverified indicator only — handle match does NOT confirm identity)."
            ),
            data={
                "platform": "GitHub",
                "username": payload.get("login", handle),
                "profile_url": profile_url,
                "account_type": payload.get("type"),
                "public_repos": payload.get("public_repos"),
                "created_at": payload.get("created_at"),
                "identity_confirmation": False,
            },
        )

    def _query_gitlab(self, handle: str, http_client: httpx.Client, timeout: float) -> OSINTFinding:
        api_url = f"https://gitlab.com/api/v4/users?username={quote(handle)}"
        outcome, payload, err = safe_get_json(
            http_client,
            "https://gitlab.com/api/v4/users",
            params={"username": handle},
            timeout=timeout,
        )
        if outcome != "ok" or not isinstance(payload, list):
            return OSINTFinding(
                module=self.module_name,
                category="username_public_profile",
                source_name="GitLab Public Users API",
                source_url=api_url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=f"GitLab public username lookup unavailable: {err or 'invalid schema'}",
                data={"platform": "GitLab", "username": handle, "error": err} if err else {"platform": "GitLab"},
            )
        if not payload:
            return OSINTFinding(
                module=self.module_name,
                category="username_public_profile",
                source_name="GitLab Public Users API",
                source_url=api_url,
                data_status=DataStatus.NOT_FOUND,
                confidence="medium",
                summary=f"No public GitLab account found for handle '{handle}'.",
                data={"platform": "GitLab", "username": handle},
            )
        user = payload[0] if isinstance(payload[0], dict) else {}
        profile_url = str(user.get("web_url") or f"https://gitlab.com/{handle}")
        return OSINTFinding(
            module=self.module_name,
            category="username_public_profile",
            source_name="GitLab Public Users API",
            source_url=profile_url,
            data_status=DataStatus.FOUND,
            confidence="low",
            summary=(
                f"Public GitLab profile exists for handle '{user.get('username', handle)}' "
                "(unverified indicator only — handle match does NOT confirm identity)."
            ),
            data={
                "platform": "GitLab",
                "username": user.get("username", handle),
                "profile_url": profile_url,
                "state": user.get("state"),
                "identity_confirmation": False,
            },
        )


class SocialOSINTAdapter(OSINTAdapter):
    module_name = "social"
    display_name = "Social Media Intelligence"
    implementation_status = "adapter_ready"
    requires_api_key = ["Platform-specific approved public API / oEmbed credentials"]
    free_tier_notes = (
        "Parses and validates public social profile URL structure locally; "
        "platform API metadata requires approved server-side credentials."
    )
    compliance_notice = "Accesses only publicly accessible or specifically authorised content. Never bypasses logins or CAPTCHAs."

    def run(
        self, target: str, http_client: httpx.Client, settings: Settings
    ) -> list[OSINTFinding]:
        cleaned = target.strip()
        if not cleaned:
            raise ValueError("Social media target cannot be empty.")

        parsed = urlparse(cleaned if "://" in cleaned else f"https://{cleaned}")
        host = (parsed.hostname or "").lower().removeprefix("www.")
        platform = KNOWN_SOCIAL_PLATFORMS.get(host, "Unrecognized / Other Platform")
        path_segments = [seg for seg in (parsed.path or "").split("/") if seg]
        extracted_handle = path_segments[0].lstrip("@") if path_segments else None

        findings = [
            OSINTFinding(
                module=self.module_name,
                category="social_profile_url_analysis",
                source_name="Public Social URL Structure Validator",
                source_url=cleaned if "://" in cleaned else "https://oembed.com/",
                data_status=DataStatus.FOUND if host in KNOWN_SOCIAL_PLATFORMS else DataStatus.NOT_FOUND,
                confidence="low",
                summary=(
                    f"Parsed public social profile URL for platform '{platform}'"
                    + (f" (path handle indicator: '{extracted_handle}')." if extracted_handle else ".")
                ),
                data={
                    "target": cleaned,
                    "platform": platform,
                    "host": host,
                    "extracted_handle_indicator": extracted_handle,
                    "identity_confirmation": False,
                },
            ),
            OSINTFinding(
                module=self.module_name,
                category="social_profile_adapter",
                source_name="Modular Social Media Metadata Adapter",
                source_url="https://oembed.com/",
                data_status=DataStatus.NOT_CONFIGURED,
                confidence="informational",
                summary="Platform-specific social API credentials not configured; no gated profile scraping performed.",
                data={"target": cleaned, "platform": platform, "adapter_status": "ready"},
            ),
        ]
        return findings


class WebOSINTAdapter(OSINTAdapter):
    module_name = "web"
    display_name = "Web Intelligence"
    implementation_status = "live"
    requires_api_key = ["Optional: GOOGLE_CSE_API_KEY & GOOGLE_CSE_CX for web index search"]
    free_tier_notes = (
        "Public HTTP metadata/security-header inspection requires no API key. "
        "Google Custom Search JSON API provides 100 free queries/day when configured server-side."
    )
    compliance_notice = "Respects robots.txt, blocks private/internal SSRF targets, and never bypasses authentication."

    def run(
        self, target: str, http_client: httpx.Client, settings: Settings
    ) -> list[OSINTFinding]:
        cleaned = target.strip()
        if not cleaned:
            raise ValueError("Web target cannot be empty.")
        timeout = settings.osint_http_timeout_seconds
        findings: list[OSINTFinding] = []

        # 1. Live public HTTP metadata inspection if target is a URL or domain
        url_candidate = cleaned if cleaned.lower().startswith(("http://", "https://")) else f"https://{cleaned}"
        parsed = urlparse(url_candidate)
        host = (parsed.hostname or "").lower()
        if _is_safe_public_web_host(host):
            findings.append(self._inspect_public_http(url_candidate, http_client, timeout))

        # 2. Optional Google Custom Search JSON API
        findings.append(self._query_google_cse(cleaned, http_client, settings, timeout))
        return findings

    def _inspect_public_http(
        self, url: str, http_client: httpx.Client, timeout: float
    ) -> OSINTFinding:
        outcome, payload, err = safe_get_text(http_client, url, timeout=timeout)
        if outcome != "ok" or not isinstance(payload, dict):
            return OSINTFinding(
                module=self.module_name,
                category="web_http_metadata",
                source_name="Public HTTP Metadata Inspector",
                source_url=url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=f"Public HTTP metadata inspection unavailable for {url}: {err or outcome}",
                data={"error": err} if err else {},
            )

        headers = payload.get("headers") or {}
        text = payload.get("text") or ""
        title_match = TITLE_RE.search(text)
        page_title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:160] if title_match else None
        sec_headers = {
            h: headers.get(h)
            for h in (
                "strict-transport-security",
                "content-security-policy",
                "x-frame-options",
                "x-content-type-options",
                "server",
            )
            if headers.get(h)
        }
        return OSINTFinding(
            module=self.module_name,
            category="web_http_metadata",
            source_name="Public HTTP Metadata Inspector",
            source_url=str(payload.get("final_url") or url),
            data_status=DataStatus.FOUND,
            confidence="medium",
            summary=(
                f"HTTP {payload.get('status_code')} at {payload.get('final_url')}"
                + (f" — Title: '{page_title}'" if page_title else "")
                + f"; {len(sec_headers)} response/security header(s) observed."
            ),
            data={
                "status_code": payload.get("status_code"),
                "final_url": payload.get("final_url"),
                "page_title": page_title,
                "observed_headers": sec_headers,
            },
        )

    def _query_google_cse(
        self, target: str, http_client: httpx.Client, settings: Settings, timeout: float
    ) -> OSINTFinding:
        if not settings.google_cse_api_key or not settings.google_cse_cx:
            return OSINTFinding(
                module=self.module_name,
                category="web_search",
                source_name="Google Custom Search JSON API",
                source_url="https://developers.google.com/custom-search/v1/overview",
                data_status=DataStatus.NOT_CONFIGURED,
                confidence="informational",
                summary=(
                    "Google Custom Search index lookup not configured. Set server-side GOOGLE_CSE_API_KEY "
                    "and GOOGLE_CSE_CX (100 free queries/day) to enable."
                ),
                data={"required_env": ["GOOGLE_CSE_API_KEY", "GOOGLE_CSE_CX"]},
            )

        api_url = "https://www.googleapis.com/customsearch/v1"
        outcome, payload, err = safe_get_json(
            http_client,
            api_url,
            params={
                "key": settings.google_cse_api_key,
                "cx": settings.google_cse_cx,
                "q": target,
                "num": 5,
            },
            timeout=timeout,
        )
        if outcome != "ok" or not isinstance(payload, dict):
            return OSINTFinding(
                module=self.module_name,
                category="web_search",
                source_name="Google Custom Search JSON API",
                source_url=api_url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=f"Google Custom Search unavailable: {err or 'invalid schema'}",
                data={"error": err} if err else {},
            )

        items = payload.get("items") or []
        results = [
            {
                "title": item.get("title"),
                "link": item.get("link"),
                "snippet": item.get("snippet"),
            }
            for item in items[:5]
            if isinstance(item, dict)
        ]
        if not results:
            return OSINTFinding(
                module=self.module_name,
                category="web_search",
                source_name="Google Custom Search JSON API",
                source_url=api_url,
                data_status=DataStatus.NOT_FOUND,
                confidence="medium",
                summary=f"No public web index results returned by Google CSE for '{target}'.",
                data={"results": []},
            )
        return OSINTFinding(
            module=self.module_name,
            category="web_search",
            source_name="Google Custom Search JSON API",
            source_url=api_url,
            data_status=DataStatus.FOUND,
            confidence="medium",
            summary=f"Google Custom Search returned {len(results)} public web reference(s) for '{target}'.",
            data={"result_count": len(results), "results": results},
        )


class ThreatOSINTAdapter(OSINTAdapter):
    module_name = "threat"
    display_name = "Threat Intelligence"
    implementation_status = "adapter_ready"
    requires_api_key = ["VIRUSTOTAL_API_KEY (free: 4 req/min, 500/day)", "OTX_API_KEY (free)"]
    free_tier_notes = (
        "Supports live server-side VirusTotal v3 (4 req/min, 500/day non-commercial) and "
        "AlienVault OTX API v1 when keys are configured."
    )
    compliance_notice = (
        "API keys are stored strictly server-side and never exposed to the browser. "
        "Threat feeds provide indicators only and do NOT establish criminality."
    )

    def run(
        self, target: str, http_client: httpx.Client, settings: Settings
    ) -> list[OSINTFinding]:
        cleaned = target.strip()
        if not cleaned:
            raise ValueError("Threat intelligence target cannot be empty.")
        timeout = settings.osint_http_timeout_seconds
        is_ip = False
        try:
            ipaddress.ip_address(cleaned)
            is_ip = True
        except ValueError:
            pass

        return [
            self._query_virustotal(cleaned, is_ip, http_client, settings, timeout),
            self._query_otx(cleaned, is_ip, http_client, settings, timeout),
        ]

    def _query_virustotal(
        self, target: str, is_ip: bool, http_client: httpx.Client, settings: Settings, timeout: float
    ) -> OSINTFinding:
        if not settings.virustotal_api_key:
            return OSINTFinding(
                module=self.module_name,
                category="threat_virustotal",
                source_name="VirusTotal v3 Threat Intelligence",
                source_url="https://www.virustotal.com/gui/home/search",
                data_status=DataStatus.NOT_CONFIGURED,
                confidence="informational",
                summary="VirusTotal v3 not configured. Set server-side VIRUSTOTAL_API_KEY to enable live queries.",
                data={"required_env": "VIRUSTOTAL_API_KEY"},
            )
        endpoint_type = "ip_addresses" if is_ip else "domains"
        api_url = f"https://www.virustotal.com/api/v3/{endpoint_type}/{quote(target)}"
        outcome, payload, err = safe_get_json(
            http_client,
            api_url,
            headers={"x-apikey": settings.virustotal_api_key},
            timeout=timeout,
        )
        if outcome != "ok" or not isinstance(payload, dict):
            return OSINTFinding(
                module=self.module_name,
                category="threat_virustotal",
                source_name="VirusTotal v3 Threat Intelligence",
                source_url=api_url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=(
                    f"No VirusTotal record indexed for '{target}'."
                    if outcome == "not_found"
                    else f"VirusTotal lookup unavailable: {err or 'invalid schema'}"
                ),
                data={"error": err} if err else {},
            )

        attrs = (payload.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        return OSINTFinding(
            module=self.module_name,
            category="threat_virustotal",
            source_name="VirusTotal v3 Threat Intelligence",
            source_url=f"https://www.virustotal.com/gui/{'ip-address' if is_ip else 'domain'}/{quote(target)}",
            data_status=DataStatus.FOUND,
            confidence="medium",
            summary=(
                f"VirusTotal analysis for '{target}': {malicious} malicious, {suspicious} suspicious "
                f"engine flag(s) (reputation: {attrs.get('reputation', 'N/A')})."
            ),
            data={
                "last_analysis_stats": stats,
                "reputation": attrs.get("reputation"),
                "malicious_count": malicious,
                "suspicious_count": suspicious,
            },
        )

    def _query_otx(
        self, target: str, is_ip: bool, http_client: httpx.Client, settings: Settings, timeout: float
    ) -> OSINTFinding:
        if not settings.otx_api_key:
            return OSINTFinding(
                module=self.module_name,
                category="threat_alienvault_otx",
                source_name="AlienVault OTX Threat Feeds",
                source_url="https://otx.alienvault.com/",
                data_status=DataStatus.NOT_CONFIGURED,
                confidence="informational",
                summary="AlienVault OTX not configured. Set server-side OTX_API_KEY to enable live pulse queries.",
                data={"required_env": "OTX_API_KEY"},
            )
        ind_type = "IPv4" if is_ip else "domain"
        api_url = f"https://otx.alienvault.com/api/v1/indicators/{ind_type}/{quote(target)}/general"
        outcome, payload, err = safe_get_json(
            http_client,
            api_url,
            headers={"X-OTX-API-KEY": settings.otx_api_key},
            timeout=timeout,
        )
        if outcome != "ok" or not isinstance(payload, dict):
            return OSINTFinding(
                module=self.module_name,
                category="threat_alienvault_otx",
                source_name="AlienVault OTX Threat Feeds",
                source_url=api_url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=(
                    f"No AlienVault OTX pulses indexed for '{target}'."
                    if outcome == "not_found"
                    else f"AlienVault OTX lookup unavailable: {err or 'invalid schema'}"
                ),
                data={"error": err} if err else {},
            )

        pulse_info = payload.get("pulse_info") or {}
        pulse_count = int(pulse_info.get("count", 0))
        pulse_names = [
            p.get("name") for p in (pulse_info.get("pulses") or [])[:10] if isinstance(p, dict) and p.get("name")
        ]
        return OSINTFinding(
            module=self.module_name,
            category="threat_alienvault_otx",
            source_name="AlienVault OTX Threat Feeds",
            source_url=f"https://otx.alienvault.com/indicator/{ind_type.lower()}/{quote(target)}",
            data_status=DataStatus.FOUND if pulse_count > 0 else DataStatus.NOT_FOUND,
            confidence="medium",
            summary=(
                f"AlienVault OTX lists {pulse_count} community threat pulse(s) referencing '{target}'."
                if pulse_count > 0
                else f"No AlienVault OTX community threat pulses found for '{target}'."
            ),
            data={"pulse_count": pulse_count, "pulse_names": pulse_names},
        )
