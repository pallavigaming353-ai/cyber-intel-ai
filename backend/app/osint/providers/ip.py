"""IP & ASN Intelligence Providers: RDAP, ipwho.is, IPinfo, AbuseIPDB, VirusTotal, GreyNoise."""

from __future__ import annotations

import time
from urllib.parse import quote

from app.config import Settings
from app.osint.base import (
    ErrorClass,
    ExecutionStatus,
    NormalizedObservation,
    ProviderAdapter,
    ProviderCategory,
    ProviderContext,
    ProviderResult,
)
from app.osint.providers.domain import _map_http_outcome
from app.security_net import safe_get_json

IP_GEO_DISCLAIMER = (
    "IP geolocation is approximate network/ISP POP level ONLY — NEVER physical device or suspect location."
)


class IPRDAPProvider(ProviderAdapter):
    name = "ip_rdap"
    display_name = "IP RDAP (rdap.org / RIR)"
    category = ProviderCategory.IP
    supported_types = ("ip_address",)
    source_type = "live"
    license = "RFC 7480-7484 Public Protocol"
    official_docs = "https://about.rdap.org/"
    limitations = "Reflects RIR netblock allocation/ISP assignment, not end-user identity."

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        started = time.monotonic()
        url = f"https://rdap.org/ip/{quote(target, safe=':')}"
        outcome, payload, err = safe_get_json(
            ctx.http_client,
            url,
            timeout=ctx.settings.osint_http_timeout_seconds,
            dns_resolver=ctx.dns_resolver,
        )
        duration_ms = int((time.monotonic() - started) * 1000)

        if outcome == "not_found":
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NO_DATA,
                duration_ms=duration_ms,
            )
        if outcome != "ok" or not payload:
            st, ec = _map_http_outcome(outcome)
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=st,
                error_class=ec,
                error_message=err,
                duration_ms=duration_ms,
            )

        data = payload.get("json") or {}
        if not isinstance(data, dict):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.ERROR,
                error_class=ErrorClass.INVALID_RESPONSE,
                error_message="Unexpected non-object IP RDAP response",
                duration_ms=duration_ms,
            )

        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            duration_ms=duration_ms,
            observations=[
                NormalizedObservation(
                    provider_name=self.name,
                    category=self.category.value,
                    source_name="RIR RDAP Allocation (rdap.org)",
                    source_url=payload.get("final_url") or url,
                    observation_type="ip_allocation",
                    entity_type="ip_address",
                    entity_value=target,
                    summary=(
                        f"RDAP netblock '{data.get('name') or data.get('handle') or 'unknown'}' "
                        f"({data.get('startAddress', '?')} – {data.get('endAddress', '?')}, "
                        f"country: {data.get('country') or 'N/A'})."
                    ),
                    raw_payload={
                        k: data.get(k)
                        for k in ("handle", "name", "type", "country", "startAddress", "endAddress", "cidr0_cidrs", "port43")
                    },
                    normalized={
                        "ip": target,
                        "handle": data.get("handle"),
                        "network_name": data.get("name"),
                        "country": data.get("country"),
                        "start_address": data.get("startAddress"),
                        "end_address": data.get("endAddress"),
                    },
                    confidence="high",
                    confidence_rationale="Authoritative RIR RDAP allocation record.",
                    limitations=self.limitations,
                )
            ],
        )


class IPWhoisGeoProvider(ProviderAdapter):
    name = "ip_ipwho"
    display_name = "ipwho.is (ASN & Approx Network Geo)"
    category = ProviderCategory.IP
    supported_types = ("ip_address",)
    source_type = "live"
    license = "ipwho.is Free Public Tier"
    official_docs = "https://ipwho.is/documentation"
    limitations = IP_GEO_DISCLAIMER

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        started = time.monotonic()
        url = f"https://ipwho.is/{quote(target, safe=':')}"
        outcome, payload, err = safe_get_json(
            ctx.http_client,
            url,
            timeout=ctx.settings.osint_http_timeout_seconds,
            dns_resolver=ctx.dns_resolver,
        )
        duration_ms = int((time.monotonic() - started) * 1000)

        if outcome != "ok" or not payload:
            st, ec = _map_http_outcome(outcome)
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=st,
                error_class=ec,
                error_message=err,
                duration_ms=duration_ms,
            )

        data = payload.get("json") or {}
        if not isinstance(data, dict) or data.get("success") is False:
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NO_DATA,
                duration_ms=duration_ms,
                error_message=str(data.get("message", "")) if isinstance(data, dict) else None,
            )

        conn_info = data.get("connection") or {}
        asn = conn_info.get("asn")
        org = conn_info.get("org") or conn_info.get("isp")
        observations = [
            NormalizedObservation(
                provider_name=self.name,
                category=self.category.value,
                source_name=self.display_name,
                source_url=url,
                observation_type="ip_network_geo",
                entity_type="ip_address",
                entity_value=target,
                summary=(
                    f"Approx network location: {data.get('city') or '?'}, {data.get('country') or '?'}; "
                    f"ASN: {f'AS{asn}' if asn else 'unknown'} ({org or 'unknown'})."
                ),
                raw_payload=data,
                normalized={
                    "ip": target,
                    "country": data.get("country"),
                    "country_code": data.get("country_code"),
                    "region": data.get("region"),
                    "city": data.get("city"),
                    "asn": f"AS{asn}" if asn else None,
                    "org": org,
                    "isp": conn_info.get("isp"),
                },
                confidence="medium",
                confidence_rationale="Commercial/public GeoIP & BGP mapping database.",
                limitations=self.limitations,
            )
        ]
        if asn:
            observations.append(
                NormalizedObservation(
                    provider_name=self.name,
                    category=self.category.value,
                    source_name="ASN Mapping (ipwho.is)",
                    source_url=url,
                    observation_type="ip_asn_link",
                    entity_type="asn",
                    entity_value=f"AS{asn}",
                    summary=f"IP '{target}' announced by AS{asn} ({org or 'unknown'}).",
                    raw_payload={"ip": target, "asn": f"AS{asn}", "org": org},
                    normalized={"parent_ip": target, "asn": f"AS{asn}", "org": org, "relation": "announced_by_asn"},
                    confidence="medium",
                    confidence_rationale="BGP ASN lookup via ipwho.is.",
                    limitations="Shared ASNs / cloud providers do not imply common ownership.",
                )
            )
        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            duration_ms=duration_ms,
            observations=observations,
        )


class IPInfoProvider(ProviderAdapter):
    name = "ip_ipinfo"
    display_name = "IPinfo API"
    category = ProviderCategory.IP
    supported_types = ("ip_address",)
    source_type = "live"
    requires_api_key = ("IPINFO_TOKEN",)
    license = "IPinfo API Terms (free tier token optional)"
    official_docs = "https://ipinfo.io/developers"
    limitations = IP_GEO_DISCLAIMER

    def is_configured(self, settings: Settings) -> bool:
        return bool(settings.ipinfo_token)

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        if not self.is_configured(ctx.settings):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NOT_CONFIGURED,
                error_class=ErrorClass.NOT_CONFIGURED,
                error_message="IPINFO_TOKEN is not configured server-side.",
            )
        started = time.monotonic()
        url = f"https://ipinfo.io/{quote(target, safe=':')}/json"
        outcome, payload, err = safe_get_json(
            ctx.http_client,
            url,
            headers={"Authorization": f"Bearer {ctx.settings.ipinfo_token}"},
            timeout=ctx.settings.osint_http_timeout_seconds,
            dns_resolver=ctx.dns_resolver,
        )
        duration_ms = int((time.monotonic() - started) * 1000)
        if outcome != "ok" or not payload:
            st, ec = _map_http_outcome(outcome)
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=st,
                error_class=ec,
                error_message=err,
                duration_ms=duration_ms,
            )
        data = payload.get("json") or {}
        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            duration_ms=duration_ms,
            observations=[
                NormalizedObservation(
                    provider_name=self.name,
                    category=self.category.value,
                    source_name=self.display_name,
                    source_url=f"https://ipinfo.io/{quote(target, safe=':')}",
                    observation_type="ip_network_geo",
                    entity_type="ip_address",
                    entity_value=target,
                    summary=f"IPinfo: {data.get('city') or '?'}, {data.get('country') or '?'} — {data.get('org') or 'unknown org'}.",
                    raw_payload=data if isinstance(data, dict) else {},
                    normalized=data if isinstance(data, dict) else {},
                    confidence="medium",
                    confidence_rationale="Authenticated IPinfo lookup.",
                    limitations=self.limitations,
                )
            ],
        )


class AbuseIPDBProvider(ProviderAdapter):
    name = "ip_abuseipdb"
    display_name = "AbuseIPDB Reputation API"
    category = ProviderCategory.IP
    supported_types = ("ip_address",)
    source_type = "live"
    requires_api_key = ("ABUSEIPDB_API_KEY",)
    license = "AbuseIPDB API Terms (free tier 1,000 req/day)"
    official_docs = "https://docs.abuseipdb.com/"
    limitations = "Community abuse reports reflect historical traffic; dynamic IPs change owners."

    def is_configured(self, settings: Settings) -> bool:
        return bool(settings.abuseipdb_api_key)

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        if not self.is_configured(ctx.settings):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NOT_CONFIGURED,
                error_class=ErrorClass.NOT_CONFIGURED,
                error_message="ABUSEIPDB_API_KEY is not configured server-side.",
            )
        started = time.monotonic()
        url = "https://api.abuseipdb.com/api/v2/check"
        outcome, payload, err = safe_get_json(
            ctx.http_client,
            url,
            params={"ipAddress": target, "maxAgeInDays": "90"},
            headers={"Key": ctx.settings.abuseipdb_api_key},
            timeout=ctx.settings.osint_http_timeout_seconds,
            dns_resolver=ctx.dns_resolver,
        )
        duration_ms = int((time.monotonic() - started) * 1000)
        if outcome != "ok" or not payload:
            st, ec = _map_http_outcome(outcome)
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=st,
                error_class=ec,
                error_message=err,
                duration_ms=duration_ms,
            )
        data = (payload.get("json") or {}).get("data") or {}
        score = data.get("abuseConfidenceScore")
        reports = data.get("totalReports")
        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            duration_ms=duration_ms,
            observations=[
                NormalizedObservation(
                    provider_name=self.name,
                    category=self.category.value,
                    source_name=self.display_name,
                    source_url=f"https://www.abuseipdb.com/check/{quote(target, safe=':')}",
                    observation_type="ip_reputation",
                    entity_type="ip_address",
                    entity_value=target,
                    summary=f"AbuseIPDB score: {score}% across {reports} report(s) (90-day window).",
                    raw_payload=data,
                    normalized={
                        "ip": target,
                        "abuse_confidence_score": score,
                        "total_reports": reports,
                        "isp": data.get("isp"),
                        "usage_type": data.get("usageType"),
                    },
                    confidence="medium",
                    confidence_rationale="Aggregated third-party community abuse reports.",
                    limitations=self.limitations,
                )
            ],
        )


class VirusTotalIPDomainProvider(ProviderAdapter):
    name = "threat_virustotal"
    display_name = "VirusTotal API v3"
    category = ProviderCategory.IP
    supported_types = ("ip_address", "domain")
    source_type = "live"
    requires_api_key = ("VIRUSTOTAL_API_KEY",)
    license = "VirusTotal Public API Terms (4 req/min free tier)"
    official_docs = "https://docs.virustotal.com/reference/overview"
    limitations = "Automated verdicts are indicators only, not proof of malicious intent or ownership."

    def is_configured(self, settings: Settings) -> bool:
        return bool(settings.virustotal_api_key)

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        if not self.is_configured(ctx.settings):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NOT_CONFIGURED,
                error_class=ErrorClass.NOT_CONFIGURED,
                error_message="VIRUSTOTAL_API_KEY is not configured server-side.",
            )
        started = time.monotonic()
        kind = "ip_addresses" if identifier_type == "ip_address" else "domains"
        gui_kind = "ip-address" if identifier_type == "ip_address" else "domain"
        url = f"https://www.virustotal.com/api/v3/{kind}/{quote(target, safe=':')}"
        outcome, payload, err = safe_get_json(
            ctx.http_client,
            url,
            headers={"x-apikey": ctx.settings.virustotal_api_key},
            timeout=ctx.settings.osint_http_timeout_seconds,
            dns_resolver=ctx.dns_resolver,
        )
        duration_ms = int((time.monotonic() - started) * 1000)
        if outcome == "not_found":
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NO_DATA,
                duration_ms=duration_ms,
            )
        if outcome != "ok" or not payload:
            st, ec = _map_http_outcome(outcome)
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=st,
                error_class=ec,
                error_message=err,
                duration_ms=duration_ms,
            )
        attrs = ((payload.get("json") or {}).get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            duration_ms=duration_ms,
            observations=[
                NormalizedObservation(
                    provider_name=self.name,
                    category=self.category.value,
                    source_name=self.display_name,
                    source_url=f"https://www.virustotal.com/gui/{gui_kind}/{quote(target, safe=':')}",
                    observation_type="threat_reputation",
                    entity_type=identifier_type,
                    entity_value=target,
                    summary=(
                        f"VirusTotal stats — malicious: {stats.get('malicious', 0)}, "
                        f"suspicious: {stats.get('suspicious', 0)}, harmless: {stats.get('harmless', 0)}."
                    ),
                    raw_payload={"last_analysis_stats": stats, "reputation": attrs.get("reputation")},
                    normalized={"target": target, "stats": stats, "reputation": attrs.get("reputation")},
                    confidence="medium",
                    confidence_rationale="Multi-engine threat-intelligence aggregation.",
                    limitations=self.limitations,
                )
            ],
        )


class GreyNoiseIPProvider(ProviderAdapter):
    name = "ip_greynoise"
    display_name = "GreyNoise Community API"
    category = ProviderCategory.IP
    supported_types = ("ip_address",)
    source_type = "live"
    requires_api_key = ("GREYNOISE_API_KEY",)
    license = "GreyNoise Community API Terms"
    official_docs = "https://docs.greynoise.io/reference/get_v3-community-ip"
    limitations = "Distinguishes mass internet scanners/RIOT services from targeted activity."

    def is_configured(self, settings: Settings) -> bool:
        return bool(settings.greynoise_api_key)

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        if not self.is_configured(ctx.settings):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NOT_CONFIGURED,
                error_class=ErrorClass.NOT_CONFIGURED,
                error_message="GREYNOISE_API_KEY is not configured server-side.",
            )
        started = time.monotonic()
        url = f"https://api.greynoise.io/v3/community/{quote(target, safe=':')}"
        outcome, payload, err = safe_get_json(
            ctx.http_client,
            url,
            headers={"key": ctx.settings.greynoise_api_key},
            timeout=ctx.settings.osint_http_timeout_seconds,
            dns_resolver=ctx.dns_resolver,
        )
        duration_ms = int((time.monotonic() - started) * 1000)
        if outcome == "not_found":
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NO_DATA,
                duration_ms=duration_ms,
            )
        if outcome != "ok" or not payload:
            st, ec = _map_http_outcome(outcome)
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=st,
                error_class=ec,
                error_message=err,
                duration_ms=duration_ms,
            )
        data = payload.get("json") or {}
        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            duration_ms=duration_ms,
            observations=[
                NormalizedObservation(
                    provider_name=self.name,
                    category=self.category.value,
                    source_name=self.display_name,
                    source_url=str(data.get("link") or f"https://viz.greynoise.io/ip/{quote(target, safe=':')}"),
                    observation_type="internet_noise",
                    entity_type="ip_address",
                    entity_value=target,
                    summary=(
                        f"GreyNoise: noise={data.get('noise')}, riot={data.get('riot')}, "
                        f"classification={data.get('classification') or 'unknown'}."
                    ),
                    raw_payload=data if isinstance(data, dict) else {},
                    normalized=data if isinstance(data, dict) else {},
                    confidence="medium",
                    confidence_rationale="GreyNoise global sensor observation.",
                    limitations=self.limitations,
                )
            ],
        )
