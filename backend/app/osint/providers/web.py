"""Web Intelligence Providers: Wayback Machine, urlscan.io, Safe Public Page Metadata,
and optional Google Custom Search (key-gated).
"""

from __future__ import annotations

import re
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
from app.security_net import safe_get_json, safe_outbound_get

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class WaybackMachineProvider(ProviderAdapter):
    name = "web_wayback"
    display_name = "Internet Archive Wayback Machine"
    category = ProviderCategory.WEB
    supported_types = ("domain", "social_url")
    source_type = "live"
    license = "Internet Archive Public API"
    official_docs = "https://archive.org/help/wayback_api.php"
    limitations = "Reflects archived public snapshots only; page may have changed since capture."

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        started = time.monotonic()
        query_url = target if "://" in target else f"https://{target}"
        outcome, payload, err = safe_get_json(
            ctx.http_client,
            "https://archive.org/wayback/available",
            params={"url": query_url},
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
        closest = ((data.get("archived_snapshots") or {}).get("closest")) or {}
        if not closest or not closest.get("available"):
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
                        source_url=f"https://web.archive.org/web/*/{quote(query_url, safe='')}",
                        observation_type="web_archive",
                        entity_type=identifier_type,
                        entity_value=target,
                        data_status="not_found",
                        summary=f"No Wayback Machine snapshot found for '{target}'.",
                        confidence="medium",
                        confidence_rationale="Wayback availability API returned empty archived_snapshots.",
                        limitations=self.limitations,
                    )
                ],
            )

        ts_raw = str(closest.get("timestamp", ""))
        iso_ts = None
        if len(ts_raw) >= 14 and ts_raw[:14].isdigit():
            iso_ts = f"{ts_raw[0:4]}-{ts_raw[4:6]}-{ts_raw[6:8]}T{ts_raw[8:10]}:{ts_raw[10:12]}:{ts_raw[12:14]}+00:00"
        snap_url = str(closest.get("url") or "")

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
                    source_url=snap_url,
                    observation_type="web_archive",
                    entity_type=identifier_type,
                    entity_value=target,
                    summary=f"Closest Wayback snapshot captured at {iso_ts or ts_raw} (HTTP {closest.get('status')}).",
                    raw_payload=closest,
                    normalized={
                        "target": target,
                        "snapshot_url": snap_url,
                        "timestamp": iso_ts or ts_raw,
                        "http_status": closest.get("status"),
                    },
                    confidence="high",
                    confidence_rationale="Direct Internet Archive availability index entry.",
                    limitations=self.limitations,
                    event_time=iso_ts,
                )
            ],
        )


class URLScanProvider(ProviderAdapter):
    name = "web_urlscan"
    display_name = "urlscan.io Public Search"
    category = ProviderCategory.WEB
    supported_types = ("domain", "ip_address")
    source_type = "live"
    license = "urlscan.io Public API Terms (optional API key for higher quota)"
    official_docs = "https://urlscan.io/docs/api/"
    limitations = "Searches previously submitted public scans only; does NOT submit active scans."

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        started = time.monotonic()
        query = f"ip:{target}" if identifier_type == "ip_address" else f"domain:{target}"
        headers = {"API-Key": ctx.settings.urlscan_api_key} if ctx.settings.urlscan_api_key else None
        outcome, payload, err = safe_get_json(
            ctx.http_client,
            "https://urlscan.io/api/v1/search/",
            params={"q": query, "size": "5"},
            headers=headers,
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
        results = data.get("results") or []
        if not results:
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NO_DATA,
                duration_ms=duration_ms,
            )

        summarized = []
        for item in results[:5]:
            if not isinstance(item, dict):
                continue
            page = item.get("page") or {}
            task = item.get("task") or {}
            summarized.append(
                {
                    "scan_url": item.get("result"),
                    "time": task.get("time"),
                    "page_url": page.get("url"),
                    "ip": page.get("ip"),
                    "country": page.get("country"),
                    "asn": page.get("asn"),
                    "title": page.get("title"),
                }
            )

        first = summarized[0] if summarized else {}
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
                    source_url=str(first.get("scan_url") or f"https://urlscan.io/search/#{quote(query, safe='')}"),
                    observation_type="public_web_scans",
                    entity_type=identifier_type,
                    entity_value=target,
                    summary=f"urlscan.io returned {data.get('total', len(results))} public historical scan(s) for '{target}'.",
                    raw_payload={"total": data.get("total"), "results": summarized},
                    normalized={"target": target, "total_scans": data.get("total"), "scans": summarized},
                    confidence="medium",
                    confidence_rationale="Community-submitted historical urlscan.io observations.",
                    limitations=self.limitations,
                    event_time=first.get("time"),
                )
            ],
        )


class WebPageMetadataProvider(ProviderAdapter):
    name = "web_metadata"
    display_name = "Public Page Metadata (SSRF-Pinned HTTP)"
    category = ProviderCategory.WEB
    supported_types = ("domain", "social_url")
    source_type = "live"
    license = "Public HTTP Metadata"
    official_docs = ""
    limitations = "Fetches up to 64 KB of public HTML headers/title via pinned-IP SSRF-safe GET; never executes JS or bypasses bot checks."

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        started = time.monotonic()
        url = target if "://" in target else f"https://{target}"
        outcome, payload, err = safe_outbound_get(
            ctx.http_client,
            url,
            timeout=ctx.settings.osint_http_timeout_seconds,
            max_bytes=65536,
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

        headers = payload.get("headers") or {}
        text = payload.get("text") or ""
        title_match = _TITLE_RE.search(text)
        title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:200] if title_match else ""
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
                    source_url=str(payload.get("final_url") or url),
                    observation_type="web_metadata",
                    entity_type=identifier_type,
                    entity_value=target,
                    summary=(
                        f"HTTP {payload.get('status_code')} at {payload.get('final_url')}"
                        + (f" — Title: '{title[:80]}'" if title else "")
                    ),
                    raw_payload={
                        "status_code": payload.get("status_code"),
                        "final_url": payload.get("final_url"),
                        "pinned_ip": payload.get("pinned_ip"),
                        "security_headers": sec_headers,
                        "title": title or None,
                    },
                    normalized={
                        "target": target,
                        "http_status": payload.get("status_code"),
                        "final_url": payload.get("final_url"),
                        "title": title or None,
                        "server": headers.get("server"),
                        "security_headers": sec_headers,
                    },
                    confidence="high",
                    confidence_rationale="Direct SSRF-safe HTTP metadata capture.",
                    limitations=self.limitations,
                )
            ],
        )


class GoogleCSEProvider(ProviderAdapter):
    name = "web_google_cse"
    display_name = "Google Custom Search API"
    category = ProviderCategory.WEB
    supported_types = ("domain", "username", "email")
    source_type = "live"
    requires_api_key = ("GOOGLE_CSE_API_KEY", "GOOGLE_CSE_CX")
    license = "Google Programmable Search JSON API Terms"
    official_docs = "https://developers.google.com/custom-search/v1/overview"
    limitations = "Requires server-side GOOGLE_CSE_API_KEY and GOOGLE_CSE_CX."

    def is_configured(self, settings: Settings) -> bool:
        return bool(settings.google_cse_api_key and settings.google_cse_cx)

    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        if not self.is_configured(ctx.settings):
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NOT_CONFIGURED,
                error_class=ErrorClass.NOT_CONFIGURED,
                error_message="GOOGLE_CSE_API_KEY / GOOGLE_CSE_CX not configured server-side.",
            )
        started = time.monotonic()
        outcome, payload, err = safe_get_json(
            ctx.http_client,
            "https://www.googleapis.com/customsearch/v1",
            params={
                "key": ctx.settings.google_cse_api_key,
                "cx": ctx.settings.google_cse_cx,
                "q": f'"{target}"',
                "num": "5",
            },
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
        items = (payload.get("json") or {}).get("items") or []
        if not items:
            return ProviderResult(
                provider_name=self.name,
                category=self.category.value,
                status=ExecutionStatus.NO_DATA,
                duration_ms=duration_ms,
            )
        clean_items = [
            {"title": i.get("title"), "link": i.get("link"), "snippet": i.get("snippet")}
            for i in items[:5]
            if isinstance(i, dict)
        ]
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
                    source_url="https://programmablesearchengine.google.com/",
                    observation_type="web_search_mentions",
                    entity_type=identifier_type,
                    entity_value=target,
                    summary=f"Found {len(clean_items)} public web mention(s) via Google CSE.",
                    raw_payload={"items": clean_items},
                    normalized={"target": target, "mentions": clean_items},
                    confidence="low",
                    confidence_rationale="Search-engine snippets require manual source verification.",
                    limitations=self.limitations,
                )
            ],
        )
