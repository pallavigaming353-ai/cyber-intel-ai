"""Module E — Live IP Intelligence (ASN, IANA/RIR RDAP, approximate network geolocation, Reverse DNS, AbuseIPDB)."""

from __future__ import annotations

import ipaddress

import httpx

from app.config import Settings
from app.models import DataStatus
from app.osint.base import OSINTAdapter, OSINTFinding, safe_get_json, status_from_outcome


def validate_public_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        ip_obj = ipaddress.ip_address(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid IP address format: '{raw}'") from exc
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise ValueError(
            f"IP address '{ip_obj}' is non-public (private/loopback/reserved). "
            "Only publicly routable IP addresses are permitted for OSINT queries."
        )
    return ip_obj


class IPOSINTAdapter(OSINTAdapter):
    module_name = "ip"
    display_name = "IP Intelligence"
    implementation_status = "live"
    requires_api_key = ["ABUSEIPDB_API_KEY (optional, for reputation score)"]
    free_tier_notes = (
        "IANA/RIR RDAP (rdap.org), ipwho.is, and Reverse DNS (PTR) require no API key. "
        "AbuseIPDB offers a free tier (1,000 checks/day) with server-side ABUSEIPDB_API_KEY."
    )
    compliance_notice = (
        "IP geolocation reflects approximate ISP/network routing only and MUST NOT be "
        "interpreted as an individual's physical location."
    )

    def run(
        self,
        target: str,
        http_client: httpx.Client,
        settings: Settings,
    ) -> list[OSINTFinding]:
        ip_obj = validate_public_ip(target)
        ip_str = str(ip_obj)
        timeout = settings.osint_http_timeout_seconds
        return [
            self._query_ip_metadata(ip_str, http_client, timeout),
            self._query_rdap(ip_str, http_client, timeout),
            self._query_reverse_dns(ip_obj, http_client, timeout),
            self._query_abuseipdb(ip_str, http_client, settings, timeout),
        ]

    def _query_ip_metadata(
        self, ip_str: str, http_client: httpx.Client, timeout: float
    ) -> OSINTFinding:
        url = f"https://ipwho.is/{ip_str}"
        outcome, payload, err = safe_get_json(http_client, url, timeout=timeout)
        if outcome != "ok" or not isinstance(payload, dict):
            return OSINTFinding(
                module=self.module_name,
                category="ip_metadata_and_geo",
                source_name="ipwho.is Public IP Metadata",
                source_url=url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=f"IP metadata lookup unavailable for {ip_str}: {err or 'invalid schema'}",
                data={"error": err} if err else {},
            )
        if payload.get("success") is False:
            return OSINTFinding(
                module=self.module_name,
                category="ip_metadata_and_geo",
                source_name="ipwho.is Public IP Metadata",
                source_url=url,
                data_status=DataStatus.NOT_FOUND,
                confidence="informational",
                summary=f"No public geolocation metadata returned for {ip_str}.",
                data={"provider_message": payload.get("message")},
            )

        conn_info = payload.get("connection") or {}
        asn = conn_info.get("asn")
        isp = conn_info.get("isp")
        org = conn_info.get("org")
        city = payload.get("city")
        region = payload.get("region")
        country = payload.get("country")
        country_code = payload.get("country_code")

        return OSINTFinding(
            module=self.module_name,
            category="ip_metadata_and_geo",
            source_name="ipwho.is Public IP Metadata",
            source_url=url,
            data_status=DataStatus.FOUND,
            confidence="medium",
            summary=(
                f"Public IP {ip_str} routed via AS{asn or 'N/A'} ({isp or org or 'Unknown ISP'}); "
                f"approximate network region: {', '.join(p for p in [city, region, country] if p) or 'Unknown'} "
                "(network-level estimate, not physical address)."
            ),
            data={
                "ip": ip_str,
                "asn": asn,
                "isp": isp,
                "org": org,
                "approximate_city": city,
                "approximate_region": region,
                "approximate_country": country,
                "approximate_country_code": country_code,
                "location_precision": "approximate_network_level_not_physical_location",
                "disclaimer": self.compliance_notice,
            },
        )

    def _query_rdap(
        self, ip_str: str, http_client: httpx.Client, timeout: float
    ) -> OSINTFinding:
        # Use IANA RDAP bootstrap redirector so all 5 RIRs (APNIC, RIPE, ARIN, LACNIC, AFRINIC) resolve accurately.
        url = f"https://rdap.org/ip/{ip_str}"
        outcome, payload, err = safe_get_json(http_client, url, timeout=timeout)
        if outcome != "ok" or not isinstance(payload, dict):
            return OSINTFinding(
                module=self.module_name,
                category="ip_rdap",
                source_name="IANA/RIR RDAP (rdap.org)",
                source_url=url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=(
                    f"No RDAP allocation record found for {ip_str}."
                    if outcome == "not_found"
                    else f"IP RDAP lookup unavailable: {err or 'invalid schema'}"
                ),
                data={"error": err} if err else {},
            )

        return OSINTFinding(
            module=self.module_name,
            category="ip_rdap",
            source_name="IANA/RIR RDAP (rdap.org)",
            source_url=url,
            data_status=DataStatus.FOUND,
            confidence="high",
            summary=(
                f"RDAP network block '{payload.get('name', 'unknown')}' "
                f"({payload.get('startAddress', '?')} - {payload.get('endAddress', '?')})."
            ),
            data={
                "handle": payload.get("handle"),
                "name": payload.get("name"),
                "startAddress": payload.get("startAddress"),
                "endAddress": payload.get("endAddress"),
                "country": payload.get("country"),
                "type": payload.get("type"),
            },
        )

    def _query_reverse_dns(
        self,
        ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
        http_client: httpx.Client,
        timeout: float,
    ) -> OSINTFinding:
        ptr_name = ip_obj.reverse_pointer
        url = f"https://dns.google/resolve?name={ptr_name}&type=PTR"
        outcome, payload, err = safe_get_json(
            http_client,
            "https://dns.google/resolve",
            params={"name": ptr_name, "type": "PTR"},
            timeout=timeout,
        )
        if outcome != "ok" or not isinstance(payload, dict):
            return OSINTFinding(
                module=self.module_name,
                category="reverse_dns",
                source_name="Google Public DNS (PTR)",
                source_url=url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=f"Reverse DNS lookup unavailable: {err or 'invalid schema'}",
                data={"error": err} if err else {},
            )
        answers = payload.get("Answer") or []
        ptrs = [str(a.get("data")) for a in answers if isinstance(a, dict) and a.get("data")]
        if not ptrs:
            return OSINTFinding(
                module=self.module_name,
                category="reverse_dns",
                source_name="Google Public DNS (PTR)",
                source_url=url,
                data_status=DataStatus.NOT_FOUND,
                confidence="high",
                summary=f"No PTR reverse DNS record published for {ip_obj}.",
                data={"ptr_query": ptr_name},
            )
        return OSINTFinding(
            module=self.module_name,
            category="reverse_dns",
            source_name="Google Public DNS (PTR)",
            source_url=url,
            data_status=DataStatus.FOUND,
            confidence="high",
            summary=f"Reverse DNS PTR resolved to {', '.join(ptrs)}.",
            data={"ptr_records": ptrs},
        )

    def _query_abuseipdb(
        self, ip_str: str, http_client: httpx.Client, settings: Settings, timeout: float
    ) -> OSINTFinding:
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip_str}&maxAgeInDays=90"
        if not settings.abuseipdb_api_key:
            return OSINTFinding(
                module=self.module_name,
                category="ip_reputation",
                source_name="AbuseIPDB v2",
                source_url="https://www.abuseipdb.com/api",
                data_status=DataStatus.NOT_CONFIGURED,
                confidence="informational",
                summary=(
                    "AbuseIPDB reputation check not configured. Set server-side ABUSEIPDB_API_KEY "
                    "(free tier: 1,000 checks/day) to enable."
                ),
                data={"required_env": "ABUSEIPDB_API_KEY"},
            )

        outcome, payload, err = safe_get_json(
            http_client,
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip_str, "maxAgeInDays": "90"},
            headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
            timeout=timeout,
        )
        if outcome != "ok" or not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            return OSINTFinding(
                module=self.module_name,
                category="ip_reputation",
                source_name="AbuseIPDB v2",
                source_url=url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=f"AbuseIPDB lookup unavailable: {err or 'invalid schema'}",
                data={"error": err} if err else {},
            )

        info = payload["data"]
        score = int(info.get("abuseConfidenceScore", 0))
        reports = int(info.get("totalReports", 0))
        return OSINTFinding(
            module=self.module_name,
            category="ip_reputation",
            source_name="AbuseIPDB v2",
            source_url=f"https://www.abuseipdb.com/check/{ip_str}",
            data_status=DataStatus.FOUND if reports > 0 else DataStatus.NOT_FOUND,
            confidence="medium",
            summary=(
                f"AbuseIPDB reports {reports} public abuse report(s) (confidence score {score}/100)."
                if reports > 0
                else "No public abuse reports indexed in AbuseIPDB over the past 90 days."
            ),
            data={
                "abuseConfidenceScore": score,
                "totalReports": reports,
                "usageType": info.get("usageType"),
                "isTor": info.get("isTor"),
                "lastReportedAt": info.get("lastReportedAt"),
            },
        )
