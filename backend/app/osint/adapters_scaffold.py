"""Modular OSINT Adapters prepared for Modules A (Phone), C (Username), F (Social), G (Web), H (Threat).

Each adapter strictly enforces:
- No fabricated results.
- Explicit `not_configured` status when a provider API key is not set server-side.
- Strict legal & ethical boundaries (no KYC/CDR/live location, no login/CAPTCHA bypass).
"""

from __future__ import annotations

import re

import httpx

from app.config import Settings
from app.models import DataStatus
from app.osint.base import OSINTAdapter, OSINTFinding

E164_RE = re.compile(r"^\+[1-9]\d{6,14}$")
COUNTRY_PREFIX_MAP = {
    "+91": "India",
    "+1": "United States / Canada (NANP)",
    "+44": "United Kingdom",
    "+971": "United Arab Emirates",
    "+65": "Singapore",
    "+61": "Australia",
    "+49": "Germany",
    "+33": "France",
}


class PhoneOSINTAdapter(OSINTAdapter):
    module_name = "phone"
    display_name = "Phone Intelligence"
    implementation_status = "adapter_ready"
    requires_api_key = ["Optional carrier/numbering API (e.g. Numverify / AbstractAPI)"]
    free_tier_notes = (
        "E.164 format validation and country-code identification run locally with zero cost. "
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
        for prefix in sorted(COUNTRY_PREFIX_MAP.keys(), key=len, reverse=True):
            if cleaned.startswith(prefix):
                country = COUNTRY_PREFIX_MAP[prefix]
                break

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
                    "country_region": country,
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
    implementation_status = "adapter_ready"
    requires_api_key = ["None (compliant public profile checks with robots.txt & rate limits)"]
    free_tier_notes = "Prepared modular adapter for public profile URL verification across supported platforms."
    compliance_notice = "Never bypasses login walls, privacy settings, or CAPTCHAs."

    def run(
        self, target: str, http_client: httpx.Client, settings: Settings
    ) -> list[OSINTFinding]:
        handle = target.strip().lstrip("@")
        if not re.match(r"^[A-Za-z0-9._-]{2,64}$", handle):
            raise ValueError(f"Invalid username format: '{target}'")
        return [
            OSINTFinding(
                module=self.module_name,
                category="username_adapter",
                source_name="Modular Username OSINT Adapter",
                source_url="https://www.robotstxt.org/",
                data_status=DataStatus.NOT_CONFIGURED,
                confidence="informational",
                summary=(
                    f"Username adapter validated handle '{handle}'. Enable approved platform "
                    "connectors in Phase 3b to run live public profile checks."
                ),
                data={"normalized_handle": handle, "adapter_status": "ready"},
            )
        ]


class SocialOSINTAdapter(OSINTAdapter):
    module_name = "social"
    display_name = "Social Media Intelligence"
    implementation_status = "adapter_ready"
    requires_api_key = ["Platform-specific approved public API / oEmbed credentials"]
    free_tier_notes = "Prepared modular adapter for public profile metadata and cross-platform links."
    compliance_notice = "Accesses only publicly accessible or specifically authorised content."

    def run(
        self, target: str, http_client: httpx.Client, settings: Settings
    ) -> list[OSINTFinding]:
        cleaned = target.strip()
        if not cleaned:
            raise ValueError("Social media target cannot be empty.")
        return [
            OSINTFinding(
                module=self.module_name,
                category="social_profile_adapter",
                source_name="Modular Social Media Metadata Adapter",
                source_url="https://oembed.com/",
                data_status=DataStatus.NOT_CONFIGURED,
                confidence="informational",
                summary="Social media public metadata adapter ready; configure approved platform API credentials.",
                data={"target": cleaned, "adapter_status": "ready"},
            )
        ]


class WebOSINTAdapter(OSINTAdapter):
    module_name = "web"
    display_name = "Web Intelligence"
    implementation_status = "adapter_ready"
    requires_api_key = ["GOOGLE_CSE_API_KEY", "GOOGLE_CSE_CX"]
    free_tier_notes = "Google Custom Search JSON API provides 100 free queries/day; paid beyond that."
    compliance_notice = "Respects robots.txt, provider terms, copyright, and rate limits."

    def run(
        self, target: str, http_client: httpx.Client, settings: Settings
    ) -> list[OSINTFinding]:
        if not settings.google_cse_api_key or not settings.google_cse_cx:
            return [
                OSINTFinding(
                    module=self.module_name,
                    category="web_search",
                    source_name="Google Custom Search JSON API",
                    source_url="https://developers.google.com/custom-search/v1/overview",
                    data_status=DataStatus.NOT_CONFIGURED,
                    confidence="informational",
                    summary=(
                        "Web search adapter not configured. Set server-side GOOGLE_CSE_API_KEY "
                        "and GOOGLE_CSE_CX (100 free queries/day) to enable."
                    ),
                    data={"required_env": ["GOOGLE_CSE_API_KEY", "GOOGLE_CSE_CX"]},
                )
            ]
        return [
            OSINTFinding(
                module=self.module_name,
                category="web_search",
                source_name="Google Custom Search JSON API",
                source_url="https://developers.google.com/custom-search/v1/overview",
                data_status=DataStatus.NOT_CONFIGURED,
                confidence="informational",
                summary="Web search adapter configured and ready for Phase 3b activation.",
                data={"adapter_status": "configured"},
            )
        ]


class ThreatOSINTAdapter(OSINTAdapter):
    module_name = "threat"
    display_name = "Threat Intelligence"
    implementation_status = "adapter_ready"
    requires_api_key = ["VIRUSTOTAL_API_KEY (free: 4 req/min, 500/day)", "OTX_API_KEY (free)"]
    free_tier_notes = (
        "VirusTotal public API (4 req/min, 500/day non-commercial), AlienVault OTX (free API key), "
        "and URLhaus (public API)."
    )
    compliance_notice = "API keys are stored strictly server-side and never exposed to the browser."

    def run(
        self, target: str, http_client: httpx.Client, settings: Settings
    ) -> list[OSINTFinding]:
        missing = []
        if not settings.virustotal_api_key:
            missing.append("VIRUSTOTAL_API_KEY")
        if not settings.otx_api_key:
            missing.append("OTX_API_KEY")
        return [
            OSINTFinding(
                module=self.module_name,
                category="threat_intel_feeds",
                source_name="VirusTotal / AlienVault OTX / URLhaus Adapter",
                source_url="https://www.virustotal.com/gui/home/search",
                data_status=DataStatus.NOT_CONFIGURED,
                confidence="informational",
                summary=(
                    "Threat intelligence adapter ready. Configure server-side "
                    f"{', '.join(missing) or 'provider keys'} to enable live feed queries."
                ),
                data={"missing_env": missing, "adapter_status": "ready"},
            )
        ]
