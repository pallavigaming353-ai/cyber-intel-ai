"""Domain Intelligence Providers: RDAP, DNS (DoH + dnspython), Certificate Transparency,
and allowlisted CLI adapters for Subfinder, dnsx, and OWASP Amass.
"""

from __future__ import annotations

import json
import time
from typing import Any
from urllib.parse import quote

from app.config import Settings
from app.osint.base import (
    ErrorClass,
    ExecutionStatus,
    NormalizedObservation,
    ProviderAdapter,
    ProviderCategory,
    ProviderContext,
    ProviderHealth,
    ProviderResult,
)
from app.security_net import safe_get_json


def _map_http_outcome(outcome: str) -> tuple[ExecutionStatus, ErrorClass]:
    if outcome == "ok":
        return ExecutionStatus.OK, ErrorClass.NONE
    if outcome == "not_found":
        return ExecutionStatus.NO_DATA, ErrorClass.NONE
    if outcome == "rate_limited":
        return ExecutionStatus.RATE_LIMITED, ErrorClass.RATE_LIMITED
    if outcome == "ssrf_blocked":
        return ExecutionStatus.ERROR, ErrorClass.SSRF_BLOCKED
    if outcome == "auth_error":
        return ExecutionStatus.ERROR, ErrorClass.AUTH_ERROR
    if outcome == "invalid_json":
        return ExecutionStatus.ERROR, ErrorClass.INVALID_RESPONSE
    return ExecutionStatus.ERROR, ErrorClass.UPSTREAM_ERROR


class DomainRDAPProvider(ProviderAdapter):
    name = "domain_rdap"
    display_name = "Domain RDAP (rdap.org)"
    category = ProviderCategory.DOMAIN
    supported_types = ("domain",)
    source_type = "live"
    license = "RFC 7480-7484 Public Protocol"
    official_docs = "https://about.rdap.org/"
    limitations = "Registrant PII is commonly redacted under GDPR/ICANN policy; authoritative registry data only."

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        started = time.monotonic()
        url = f"https://rdap.org/domain/{quote(target, safe='')}"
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
                observations=[
                    NormalizedObservation(
                        provider_name=self.name,
                        category=self.category.value,
                        source_name="RDAP Registry Bootstrap (rdap.org)",
                        source_url=url,
                        observation_type="domain_registration",
                        entity_type="domain",
                        entity_value=target,
                        data_status="not_found",
                        summary=f"No RDAP registration record found for domain '{target}'.",
                        confidence="high",
                        confidence_rationale="Authoritative RDAP lookup returned HTTP 404.",
                        limitations=self.limitations,
                    )
                ],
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
                error_message="Unexpected non-object RDAP response",
                duration_ms=duration_ms,
            )

        nameservers = [
            str(ns.get("ldhName", "")).lower().rstrip(".")
            for ns in (data.get("nameservers") or [])
            if isinstance(ns, dict) and ns.get("ldhName")
        ]
        events: dict[str, str] = {}
        for ev in data.get("events") or []:
            if isinstance(ev, dict) and ev.get("eventAction") and ev.get("eventDate"):
                events[str(ev["eventAction"])] = str(ev["eventDate"])

        registrar = ""
        for ent in data.get("entities") or []:
            if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
                vcard = ent.get("vcardArray") or []
                if len(vcard) == 2 and isinstance(vcard[1], list):
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            registrar = str(item[3])
                            break
                if registrar:
                    break

        statuses = [str(s) for s in (data.get("status") or [])]
        observations: list[NormalizedObservation] = [
            NormalizedObservation(
                provider_name=self.name,
                category=self.category.value,
                source_name="RDAP Registry Bootstrap (rdap.org)",
                source_url=payload.get("final_url") or url,
                observation_type="domain_registration",
                entity_type="domain",
                entity_value=target,
                summary=(
                    f"RDAP record for '{target}'"
                    + (f" via registrar '{registrar}'" if registrar else "")
                    + f"; {len(nameservers)} nameserver(s), status: {', '.join(statuses[:3]) or 'unspecified'}."
                ),
                raw_payload=data,
                normalized={
                    "domain": target,
                    "handle": data.get("handle"),
                    "registrar": registrar or None,
                    "nameservers": nameservers,
                    "status": statuses,
                    "events": events,
                },
                confidence="high",
                confidence_rationale="Direct authoritative RDAP registry response.",
                limitations=self.limitations,
                event_time=events.get("registration"),
            )
        ]

        for ns in nameservers[:10]:
            observations.append(
                NormalizedObservation(
                    provider_name=self.name,
                    category=self.category.value,
                    source_name="RDAP Nameserver Record",
                    source_url=payload.get("final_url") or url,
                    observation_type="nameserver",
                    entity_type="domain",
                    entity_value=ns,
                    summary=f"Nameserver '{ns}' delegated for '{target}'.",
                    raw_payload={"domain": target, "nameserver": ns},
                    normalized={"parent_domain": target, "nameserver": ns, "relation": "uses_nameserver"},
                    confidence="high",
                    confidence_rationale="Listed in authoritative RDAP nameservers array.",
                    limitations="Shared nameservers do not prove common ownership.",
                )
            )

        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            duration_ms=duration_ms,
            observations=observations,
        )


class DomainDNSProvider(ProviderAdapter):
    name = "domain_dns"
    display_name = "Domain DNS (Google DoH + dnspython)"
    category = ProviderCategory.DOMAIN
    supported_types = ("domain",)
    source_type = "live"
    license = "Public DNS Protocol"
    official_docs = "https://developers.google.com/speed/public-dns/docs/doh/json"
    limitations = "DNS reflects current resolver view and may differ by geography or TTL/CDN routing."

    RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CAA")

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        started = time.monotonic()
        records: dict[str, list[str]] = {}
        errors: list[str] = []
        observations: list[NormalizedObservation] = []

        for rtype in self.RECORD_TYPES:
            if ctx.is_cancelled():
                return ProviderResult(
                    provider_name=self.name,
                    category=self.category.value,
                    status=ExecutionStatus.CANCELLED,
                    error_class=ErrorClass.CANCELLED,
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
            outcome, payload, err = safe_get_json(
                ctx.http_client,
                "https://dns.google/resolve",
                params={"name": target, "type": rtype},
                timeout=ctx.settings.osint_http_timeout_seconds,
                dns_resolver=ctx.dns_resolver,
            )
            if outcome == "ok" and payload and isinstance(payload.get("json"), dict):
                answers = payload["json"].get("Answer") or []
                values = [str(a.get("data", "")).strip() for a in answers if isinstance(a, dict) and a.get("data")]
                if values:
                    records[rtype] = values
            elif outcome not in ("not_found",):
                if err:
                    errors.append(f"{rtype}: {err}")

        # Local dnspython fallback only when DoH yielded zero records
        if not records and not errors:
            try:
                import dns.resolver

                for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
                    try:
                        ans = dns.resolver.resolve(target, rtype, lifetime=4.0)
                        vals = [str(r).strip() for r in ans]
                        if vals:
                            records[rtype] = vals
                    except Exception:
                        continue
            except ImportError:
                pass

        duration_ms = int((time.monotonic() - started) * 1000)

        if not records:
            if errors:
                return ProviderResult(
                    provider_name=self.name,
                    category=self.category.value,
                    status=ExecutionStatus.ERROR,
                    error_class=ErrorClass.UPSTREAM_ERROR,
                    error_message="; ".join(errors[:3]),
                    duration_ms=duration_ms,
                )
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NO_DATA,
                duration_ms=duration_ms,
                observations=[
                    NormalizedObservation(
                        provider_name=self.name,
                        category=self.category.value,
                        source_name="Google Public DNS-over-HTTPS",
                        source_url=f"https://dns.google/resolve?name={quote(target, safe='')}",
                        observation_type="dns_records",
                        entity_type="domain",
                        entity_value=target,
                        data_status="not_found",
                        summary=f"No public DNS records returned for '{target}'.",
                        confidence="medium",
                        confidence_rationale="Checked A, AAAA, MX, NS, TXT, CAA records.",
                        limitations=self.limitations,
                    )
                ],
            )

        summary_parts = [f"{k}={len(v)}" for k, v in records.items()]
        observations.append(
            NormalizedObservation(
                provider_name=self.name,
                category=self.category.value,
                source_name="Google Public DNS-over-HTTPS",
                source_url=f"https://dns.google/resolve?name={quote(target, safe='')}",
                observation_type="dns_records",
                entity_type="domain",
                entity_value=target,
                summary=f"Resolved DNS records for '{target}': {', '.join(summary_parts)}.",
                raw_payload=records,
                normalized={"domain": target, "records": records},
                confidence="high",
                confidence_rationale="Direct DNS-over-HTTPS query responses.",
                limitations=self.limitations,
            )
        )

        # Emit correlated IP and NS observations for the correlation graph
        for rtype in ("A", "AAAA"):
            for ip_val in records.get(rtype, [])[:10]:
                observations.append(
                    NormalizedObservation(
                        provider_name=self.name,
                        category=self.category.value,
                        source_name=f"DNS {rtype} Record",
                        source_url=f"https://dns.google/resolve?name={quote(target, safe='')}&type={rtype}",
                        observation_type=f"dns_{rtype.lower()}",
                        entity_type="ip_address",
                        entity_value=ip_val,
                        summary=f"Domain '{target}' resolves ({rtype}) to IP '{ip_val}'.",
                        raw_payload={"domain": target, "type": rtype, "value": ip_val},
                        normalized={"parent_domain": target, "ip": ip_val, "relation": "resolves_to"},
                        confidence="high",
                        confidence_rationale=f"Current DNS {rtype} record answer.",
                        limitations="Shared hosting / CDN IPs do NOT imply common ownership.",
                    )
                )

        for mx_val in records.get("MX", [])[:10]:
            mx_host = mx_val.split()[-1].rstrip(".").lower()
            if mx_host:
                observations.append(
                    NormalizedObservation(
                        provider_name=self.name,
                        category=self.category.value,
                        source_name="DNS MX Record",
                        source_url=f"https://dns.google/resolve?name={quote(target, safe='')}&type=MX",
                        observation_type="dns_mx",
                        entity_type="domain",
                        entity_value=mx_host,
                        summary=f"Domain '{target}' uses mail exchanger '{mx_host}'.",
                        raw_payload={"domain": target, "mx": mx_val},
                        normalized={"parent_domain": target, "mx_host": mx_host, "relation": "uses_mail_server"},
                        confidence="high",
                        confidence_rationale="Current DNS MX record answer.",
                        limitations="Shared email providers (e.g., Google/Microsoft) do not imply ownership.",
                    )
                )

        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            duration_ms=duration_ms,
            observations=observations,
        )


class DomainCTProvider(ProviderAdapter):
    name = "domain_ct"
    display_name = "Certificate Transparency (crt.sh)"
    category = ProviderCategory.DOMAIN
    supported_types = ("domain",)
    source_type = "live"
    license = "Public CT Logs (RFC 6962)"
    official_docs = "https://crt.sh/"
    limitations = "crt.sh is occasionally rate-limited or returns 502; wildcard certs and historical entries may no longer be active."

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        started = time.monotonic()
        url = f"https://crt.sh/?q={quote(target, safe='')}&output=json"
        outcome, payload, err = safe_get_json(
            ctx.http_client,
            url,
            timeout=ctx.settings.osint_http_timeout_seconds,
            max_bytes=524288,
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

        entries = payload.get("json")
        if not isinstance(entries, list):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.ERROR,
                error_class=ErrorClass.INVALID_RESPONSE,
                error_message="crt.sh returned unexpected non-list JSON",
                duration_ms=duration_ms,
            )

        if not entries:
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NO_DATA,
                duration_ms=duration_ms,
            )

        subdomains: set[str] = set()
        issuers: set[str] = set()
        earliest_nb: str | None = None
        for entry in entries[:250]:
            if not isinstance(entry, dict):
                continue
            name_val = str(entry.get("name_value", ""))
            for line in name_val.splitlines():
                host = line.strip().lower().lstrip("*.")
                if host and (host == target or host.endswith(f".{target}")):
                    subdomains.add(host)
            issuer = str(entry.get("issuer_name", "")).strip()
            if issuer:
                issuers.add(issuer)
            nb = str(entry.get("not_before", "")).strip()
            if nb and (earliest_nb is None or nb < earliest_nb):
                earliest_nb = nb

        sorted_subs = sorted(subdomains)[:100]
        observations: list[NormalizedObservation] = [
            NormalizedObservation(
                provider_name=self.name,
                category=self.category.value,
                source_name="Certificate Transparency (crt.sh)",
                source_url=url,
                observation_type="certificate_transparency",
                entity_type="domain",
                entity_value=target,
                summary=(
                    f"Found {len(entries)} CT log entry/entries and {len(sorted_subs)} unique "
                    f"hostname(s) for '{target}'."
                ),
                raw_payload={"entry_count": len(entries), "sample": entries[:10]},
                normalized={
                    "domain": target,
                    "certificate_count": len(entries),
                    "subdomains": sorted_subs,
                    "issuers": sorted(issuers)[:10],
                    "earliest_not_before": earliest_nb,
                },
                confidence="high",
                confidence_rationale="Public RFC 6962 Certificate Transparency log entries.",
                limitations=self.limitations,
                event_time=earliest_nb,
            )
        ]

        for sub in sorted_subs[:20]:
            if sub == target:
                continue
            observations.append(
                NormalizedObservation(
                    provider_name=self.name,
                    category=self.category.value,
                    source_name="CT Log Subdomain",
                    source_url=url,
                    observation_type="subdomain",
                    entity_type="domain",
                    entity_value=sub,
                    summary=f"Certificate logged for subdomain '{sub}' under '{target}'.",
                    raw_payload={"parent_domain": target, "subdomain": sub},
                    normalized={"parent_domain": target, "subdomain": sub, "relation": "has_subdomain"},
                    confidence="medium",
                    confidence_rationale="Observed in CT log; host may be decommissioned or inactive.",
                    limitations="Confirm live DNS resolution separately before assuming active service.",
                )
            )

        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            duration_ms=duration_ms,
            observations=observations,
        )


class _BaseDomainCLIProvider(ProviderAdapter):
    tool_id: str = ""
    category = ProviderCategory.DOMAIN
    supported_types = ("domain",)
    source_type = "cli_tool"

    def health(self, settings: Settings, tool_runner: Any = None) -> ProviderHealth:
        installed = bool(tool_runner and tool_runner.resolve_binary(self.tool_id))
        version = tool_runner.detect_version(self.tool_id) if installed else ""
        return ProviderHealth(
            provider_name=self.name,
            category=self.category.value,
            display_name=self.display_name,
            supported_types=list(self.supported_types),
            source_type=self.source_type,
            configured=installed,
            available=installed,
            requires_api_key=[],
            license=self.license,
            status="ready" if installed else "tool_missing",
            detail=(
                f"Allowlisted CLI binary installed ({version})"
                if installed
                else f"Optional CLI tool '{self.tool_id}' is not installed on this host."
            ),
            version=version or "",
            limitations=self.limitations,
            official_docs=self.official_docs,
        )

    def _build_args(self, target: str) -> list[str]:
        raise NotImplementedError

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        if not ctx.tool_runner or not ctx.tool_runner.resolve_binary(self.tool_id):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NOT_CONFIGURED,
                source_type=self.source_type,
                error_class=ErrorClass.TOOL_UNAVAILABLE,
                error_message=f"CLI tool '{self.tool_id}' is not installed on host.",
            )
        res = ctx.tool_runner.run(
            self.tool_id,
            self._build_args(target),
            timeout=ctx.settings.osint_tool_timeout_seconds,
            cancel_event=ctx.cancel_event,
        )
        if res.cancelled:
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.CANCELLED,
                source_type=self.source_type,
                error_class=ErrorClass.CANCELLED,
                error_message=res.error,
                duration_ms=res.duration_ms,
            )
        if res.timed_out:
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.TIMEOUT,
                source_type=self.source_type,
                error_class=ErrorClass.TIMEOUT,
                error_message=res.error,
                duration_ms=res.duration_ms,
            )
        if not res.ok:
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.ERROR,
                source_type=self.source_type,
                error_class=ErrorClass.UPSTREAM_ERROR,
                error_message=res.error,
                duration_ms=res.duration_ms,
            )
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        if not lines:
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NO_DATA,
                source_type=self.source_type,
                duration_ms=res.duration_ms,
            )
        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            source_type=self.source_type,
            duration_ms=res.duration_ms,
            observations=[
                NormalizedObservation(
                    provider_name=self.name,
                    category=self.category.value,
                    source_name=self.display_name,
                    source_url=self.official_docs,
                    observation_type="subdomain_enum",
                    entity_type="domain",
                    entity_value=target,
                    source_type=self.source_type,
                    summary=f"{self.display_name} returned {len(lines)} passive record(s) for '{target}'.",
                    raw_payload={"lines": lines[:200], "truncated": res.truncated},
                    normalized={"domain": target, "results": lines[:200]},
                    confidence="medium",
                    confidence_rationale="Aggregated passive open-source enumeration output.",
                    limitations=self.limitations,
                )
            ],
        )


class SubfinderCLIProvider(_BaseDomainCLIProvider):
    name = "domain_subfinder"
    display_name = "Subfinder (Passive CLI)"
    tool_id = "subfinder"
    license = "MIT"
    official_docs = "https://github.com/projectdiscovery/subfinder"
    limitations = "Requires Subfinder binary installed; passive sources only."
    enabled_by_default = False

    def _build_args(self, target: str) -> list[str]:
        return ["-d", target, "-silent"]


class DNSXCLIProvider(_BaseDomainCLIProvider):
    name = "domain_dnsx"
    display_name = "dnsx (DNS Toolkit CLI)"
    tool_id = "dnsx"
    license = "MIT"
    official_docs = "https://github.com/projectdiscovery/dnsx"
    limitations = "Requires dnsx binary installed; used strictly for passive DNS resolution checks."
    enabled_by_default = False

    def _build_args(self, target: str) -> list[str]:
        return ["-d", target, "-silent", "-a", "-aaaa", "-mx", "-ns", "-resp"]


class AmassCLIProvider(_BaseDomainCLIProvider):
    name = "domain_amass"
    display_name = "OWASP Amass (Passive CLI)"
    tool_id = "amass"
    license = "Apache-2.0"
    official_docs = "https://github.com/owasp-amass/amass"
    limitations = "Requires Amass binary installed; restricted strictly to `-passive` mode."
    enabled_by_default = False

    def _build_args(self, target: str) -> list[str]:
        return ["enum", "-passive", "-d", target]
