"""Email Intelligence Providers: DNS MX/SPF/DKIM/DMARC, disposable check,
HIBP (strictly API-key-gated), and theHarvester CLI adapter (GPL-2.0 reviewed).
"""

from __future__ import annotations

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
from app.osint.providers.domain import _map_http_outcome
from app.security_net import safe_get_json

DISPOSABLE_DOMAINS = frozenset(
    {
        "mailinator.com", "guerrillamail.com", "guerrillamail.net", "tempmail.com",
        "temp-mail.org", "10minutemail.com", "yopmail.com", "sharklasers.com",
        "trashmail.com", "throwawaymail.com",
    }
)
COMMON_DKIM_SELECTORS = ("google", "default", "selector1", "selector2", "k1")


class EmailDNSAuthProvider(ProviderAdapter):
    name = "email_dns_auth"
    display_name = "Email Domain Auth (MX, SPF, DKIM, DMARC)"
    category = ProviderCategory.EMAIL
    supported_types = ("email",)
    source_type = "live"
    license = "Public DNS Protocol"
    official_docs = "https://developers.google.com/speed/public-dns/docs/doh/json"
    limitations = "Validates domain mail infrastructure only; never verifies inbox existence or reads private email."

    def _query_txt(self, ctx: ProviderContext, host: str) -> list[str]:
        outcome, payload, _ = safe_get_json(
            ctx.http_client,
            "https://dns.google/resolve",
            params={"name": host, "type": "TXT"},
            timeout=ctx.settings.osint_http_timeout_seconds,
            dns_resolver=ctx.dns_resolver,
        )
        if outcome != "ok" or not payload or not isinstance(payload.get("json"), dict):
            return []
        return [
            str(a.get("data", "")).strip().strip('"')
            for a in (payload["json"].get("Answer") or [])
            if isinstance(a, dict) and a.get("data")
        ]

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        started = time.monotonic()
        domain = target.split("@", 1)[1].lower()
        disposable = domain in DISPOSABLE_DOMAINS

        mx_outcome, mx_payload, mx_err = safe_get_json(
            ctx.http_client,
            "https://dns.google/resolve",
            params={"name": domain, "type": "MX"},
            timeout=ctx.settings.osint_http_timeout_seconds,
            dns_resolver=ctx.dns_resolver,
        )
        mx_records: list[str] = []
        if mx_outcome == "ok" and mx_payload and isinstance(mx_payload.get("json"), dict):
            mx_records = [
                str(a.get("data", "")).strip()
                for a in (mx_payload["json"].get("Answer") or [])
                if isinstance(a, dict) and a.get("data")
            ]

        txt_root = self._query_txt(ctx, domain)
        spf_records = [t for t in txt_root if t.lower().startswith("v=spf1")]
        dmarc_records = [t for t in self._query_txt(ctx, f"_dmarc.{domain}") if "v=dmarc1" in t.lower()]
        dkim_found: dict[str, list[str]] = {}
        for sel in COMMON_DKIM_SELECTORS:
            if ctx.is_cancelled():
                break
            vals = [t for t in self._query_txt(ctx, f"{sel}._domainkey.{domain}") if "v=dkim1" in t.lower() or "p=" in t.lower()]
            if vals:
                dkim_found[sel] = vals

        duration_ms = int((time.monotonic() - started) * 1000)

        if mx_outcome not in ("ok", "not_found") and not spf_records and not dmarc_records:
            st, ec = _map_http_outcome(mx_outcome)
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=st,
                error_class=ec,
                error_message=mx_err,
                duration_ms=duration_ms,
            )

        observations = [
            NormalizedObservation(
                provider_name=self.name,
                category=self.category.value,
                source_name="Google Public DNS-over-HTTPS (Email Auth)",
                source_url=f"https://dns.google/resolve?name={quote(domain, safe='')}&type=MX",
                observation_type="email_infrastructure",
                entity_type="email",
                entity_value=target,
                summary=(
                    f"Domain '{domain}': MX={len(mx_records)}, SPF={len(spf_records)}, "
                    f"DMARC={len(dmarc_records)}, DKIM selectors={len(dkim_found)}, "
                    f"disposable={'yes' if disposable else 'no'}."
                ),
                raw_payload={
                    "domain": domain,
                    "mx": mx_records,
                    "spf": spf_records,
                    "dmarc": dmarc_records,
                    "dkim": dkim_found,
                },
                normalized={
                    "email": target,
                    "domain": domain,
                    "disposable": disposable,
                    "has_mx": bool(mx_records),
                    "mx_records": mx_records,
                    "spf_records": spf_records,
                    "dmarc_records": dmarc_records,
                    "dkim_selectors_found": sorted(dkim_found.keys()),
                },
                confidence="high",
                confidence_rationale="Direct DNS-over-HTTPS checks for domain mail authentication.",
                limitations=self.limitations,
            ),
            NormalizedObservation(
                provider_name=self.name,
                category=self.category.value,
                source_name="Email Domain Extraction",
                source_url=f"https://dns.google/resolve?name={quote(domain, safe='')}",
                observation_type="email_domain_link",
                entity_type="domain",
                entity_value=domain,
                summary=f"Email address '{target}' belongs to domain '{domain}'.",
                raw_payload={"email": target, "domain": domain},
                normalized={"parent_email": target, "domain": domain, "relation": "uses_domain"},
                confidence="high",
                confidence_rationale="Deterministic RFC 5322 domain extraction.",
                limitations="Public webmail domains (e.g. gmail.com) do not link users together.",
            ),
        ]

        return ProviderResult(
            provider_name=self.name,
            category=self.category.value,
            status=ExecutionStatus.OK,
            duration_ms=duration_ms,
            observations=observations,
        )


class HIBPEmailProvider(ProviderAdapter):
    name = "email_hibp"
    display_name = "Have I Been Pwned (Breach Exposure API)"
    category = ProviderCategory.EMAIL
    supported_types = ("email",)
    source_type = "live"
    requires_api_key = ("HIBP_API_KEY",)
    license = "HIBP Paid Commercial API Terms"
    official_docs = "https://haveibeenpwned.com/API/v3"
    limitations = "Requires paid HIBP_API_KEY server-side. Returns breach names only, never passwords."

    def is_configured(self, settings: Settings) -> bool:
        return bool(settings.hibp_api_key)

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        if not self.is_configured(ctx.settings):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NOT_CONFIGURED,
                error_class=ErrorClass.NOT_CONFIGURED,
                error_message="HIBP_API_KEY is not configured server-side.",
            )

        started = time.monotonic()
        url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(target, safe='')}"
        outcome, payload, err = safe_get_json(
            ctx.http_client,
            url,
            params={"truncateResponse": "false"},
            headers={"hibp-api-key": ctx.settings.hibp_api_key},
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
                        source_name=self.display_name,
                        source_url="https://haveibeenpwned.com/",
                        observation_type="breach_exposure",
                        entity_type="email",
                        entity_value=target,
                        data_status="not_found",
                        summary=f"No indexed public breaches reported by HIBP for '{target}'.",
                        confidence="high",
                        confidence_rationale="HIBP v3 API returned HTTP 404 (no breach record).",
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

        breaches = payload.get("json")
        if not isinstance(breaches, list):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.ERROR,
                error_class=ErrorClass.INVALID_RESPONSE,
                error_message="Unexpected HIBP response structure",
                duration_ms=duration_ms,
            )

        names = [str(b.get("Name")) for b in breaches if isinstance(b, dict) and b.get("Name")]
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
                    source_url="https://haveibeenpwned.com/",
                    observation_type="breach_exposure",
                    entity_type="email",
                    entity_value=target,
                    summary=f"Email '{target}' appeared in {len(names)} public breach dataset(s): {', '.join(names[:8])}.",
                    raw_payload={"breach_count": len(names), "breaches": names},
                    normalized={"email": target, "breach_count": len(names), "breach_names": names},
                    confidence="high",
                    confidence_rationale="Authoritative HIBP v3 breach registry match.",
                    limitations=self.limitations,
                )
            ],
        )


class TheHarvesterCLIProvider(ProviderAdapter):
    name = "email_theharvester"
    display_name = "theHarvester (Passive CLI)"
    category = ProviderCategory.EMAIL
    supported_types = ("domain",)
    source_type = "cli_tool"
    license = "GPL-2.0 (external binary only; not vendored)"
    official_docs = "https://github.com/laramies/theHarvester"
    limitations = "GPL-2.0 external CLI only; not installed by default. Passive public sources only."
    enabled_by_default = False

    def health(self, settings: Settings, tool_runner: Any = None) -> ProviderHealth:
        installed = bool(tool_runner and tool_runner.resolve_binary("theharvester"))
        version = tool_runner.detect_version("theharvester") if installed else ""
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
                f"Optional GPL-2.0 CLI installed ({version})"
                if installed
                else "Optional external CLI 'theHarvester' not installed on host."
            ),
            version=version or "",
            limitations=self.limitations,
            official_docs=self.official_docs,
        )

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        if not ctx.tool_runner or not ctx.tool_runner.resolve_binary("theharvester"):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NOT_CONFIGURED,
                source_type=self.source_type,
                error_class=ErrorClass.TOOL_UNAVAILABLE,
                error_message="CLI tool 'theHarvester' is not installed on host.",
            )
        res = ctx.tool_runner.run(
            "theharvester",
            ["-d", target, "-b", "crtsh,anubis"],
            timeout=ctx.settings.osint_tool_timeout_seconds,
            cancel_event=ctx.cancel_event,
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
                    observation_type="passive_harvest",
                    entity_type="domain",
                    entity_value=target,
                    source_type=self.source_type,
                    summary=f"theHarvester passive scan completed ({len(res.stdout.splitlines())} lines).",
                    raw_payload={"stdout_preview": res.stdout[:4000], "truncated": res.truncated},
                    normalized={"domain": target, "line_count": len(res.stdout.splitlines())},
                    confidence="low",
                    confidence_rationale="Aggregated third-party passive discovery output.",
                    limitations=self.limitations,
                )
            ],
        )
