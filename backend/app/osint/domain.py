"""Module D — Live Domain Intelligence (RDAP, DNS-over-HTTPS, Certificate Transparency)."""

from __future__ import annotations

import re
from urllib.parse import urlparse

import httpx

from app.config import Settings
from app.models import DataStatus
from app.osint.base import OSINTAdapter, OSINTFinding, safe_get_json, status_from_outcome

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


def normalize_domain(raw: str) -> str:
    val = raw.strip().lower()
    if "://" in val:
        parsed = urlparse(val)
        val = (parsed.hostname or "").lower()
    val = val.rstrip(".")
    if not DOMAIN_RE.match(val):
        raise ValueError(f"Invalid domain format: '{raw}'")
    return val


class DomainOSINTAdapter(OSINTAdapter):
    module_name = "domain"
    display_name = "Domain Intelligence"
    implementation_status = "live"
    requires_api_key: list[str] = []
    free_tier_notes = (
        "Uses free public standards-based endpoints: RDAP (rdap.org), "
        "Google DNS-over-HTTPS (dns.google), and Certificate Transparency (crt.sh)."
    )
    compliance_notice = "Queries only publicly registered domain, DNS, and CT log metadata."

    def run(
        self,
        target: str,
        http_client: httpx.Client,
        settings: Settings,
    ) -> list[OSINTFinding]:
        domain = normalize_domain(target)
        timeout = settings.osint_http_timeout_seconds
        findings: list[OSINTFinding] = []
        findings.append(self._query_rdap(domain, http_client, timeout))
        findings.append(self._query_dns(domain, http_client, timeout))
        findings.append(self._query_ct(domain, http_client, timeout))
        return findings

    def _query_rdap(
        self, domain: str, http_client: httpx.Client, timeout: float
    ) -> OSINTFinding:
        url = f"https://rdap.org/domain/{domain}"
        outcome, payload, err = safe_get_json(http_client, url, timeout=timeout)
        if outcome != "ok" or not isinstance(payload, dict):
            return OSINTFinding(
                module=self.module_name,
                category="rdap_registration",
                source_name="RDAP (rdap.org)",
                source_url=url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=(
                    f"No RDAP registration record found for {domain}."
                    if outcome == "not_found"
                    else f"RDAP lookup unavailable for {domain}: {err or 'invalid schema'}"
                ),
                data={"error": err} if err else {},
            )

        events = {
            e.get("eventAction"): e.get("eventDate")
            for e in payload.get("events", [])
            if isinstance(e, dict) and e.get("eventAction")
        }
        nameservers = [
            ns.get("ldhName")
            for ns in payload.get("nameservers", [])
            if isinstance(ns, dict) and ns.get("ldhName")
        ]
        registrar = None
        for ent in payload.get("entities", []):
            if isinstance(ent, dict) and "registrar" in (ent.get("roles") or []):
                vcard = ent.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            registrar = str(item[3])
                            break
        status_flags = [s for s in payload.get("status", []) if isinstance(s, str)]
        whois_port43 = payload.get("port43")

        return OSINTFinding(
            module=self.module_name,
            category="rdap_registration",
            source_name="RDAP (rdap.org)",
            source_url=url,
            data_status=DataStatus.FOUND,
            confidence="high",
            summary=(
                f"RDAP record found for {domain}"
                + (f" (Registrar: {registrar})" if registrar else "")
                + (f", {len(nameservers)} nameserver(s)." if nameservers else ".")
            ),
            data={
                "ldhName": payload.get("ldhName", domain),
                "handle": payload.get("handle"),
                "registrar": registrar,
                "whois_server": whois_port43,
                "status": status_flags,
                "events": events,
                "nameservers": nameservers,
            },
        )

    def _query_dns(
        self, domain: str, http_client: httpx.Client, timeout: float
    ) -> OSINTFinding:
        base_url = "https://dns.google/resolve"
        record_types = ["A", "AAAA", "MX", "NS", "TXT", "CAA"]
        records: dict[str, list[str]] = {}
        any_nxdomain = False
        unavailable_errors: list[str] = []
        rate_limited = False

        for rtype in record_types:
            outcome, payload, err = safe_get_json(
                http_client,
                base_url,
                params={"name": domain, "type": rtype},
                timeout=timeout,
            )
            if outcome == "rate_limited":
                rate_limited = True
                continue
            if outcome != "ok" or not isinstance(payload, dict):
                unavailable_errors.append(f"{rtype}: {err or 'invalid response'}")
                continue
            rcode = payload.get("Status")
            if rcode == 3:  # NXDOMAIN
                any_nxdomain = True
                continue
            answers = payload.get("Answer") or []
            if isinstance(answers, list):
                vals = [str(a.get("data")) for a in answers if isinstance(a, dict) and a.get("data")]
                if vals:
                    records[rtype] = vals

        source_url = f"{base_url}?name={domain}&type=ANY"
        if records:
            total = sum(len(v) for v in records.values())
            return OSINTFinding(
                module=self.module_name,
                category="dns_records",
                source_name="Google Public DNS (DoH)",
                source_url=source_url,
                data_status=DataStatus.FOUND,
                confidence="high",
                summary=f"Resolved {total} public DNS record(s) across {', '.join(records.keys())}.",
                data={"records": records, "partial_errors": unavailable_errors},
            )
        if rate_limited:
            return OSINTFinding(
                module=self.module_name,
                category="dns_records",
                source_name="Google Public DNS (DoH)",
                source_url=source_url,
                data_status=DataStatus.RATE_LIMITED,
                confidence="informational",
                summary=f"DNS resolver rate-limited requests for {domain}.",
                data={},
            )
        if any_nxdomain and not unavailable_errors:
            return OSINTFinding(
                module=self.module_name,
                category="dns_records",
                source_name="Google Public DNS (DoH)",
                source_url=source_url,
                data_status=DataStatus.NOT_FOUND,
                confidence="high",
                summary=f"DNS returned NXDOMAIN (no public DNS records exist for {domain}).",
                data={"rcode": "NXDOMAIN"},
            )
        if unavailable_errors:
            return OSINTFinding(
                module=self.module_name,
                category="dns_records",
                source_name="Google Public DNS (DoH)",
                source_url=source_url,
                data_status=DataStatus.UNAVAILABLE,
                confidence="informational",
                summary=f"DNS lookup unavailable for {domain}.",
                data={"errors": unavailable_errors},
            )
        return OSINTFinding(
            module=self.module_name,
            category="dns_records",
            source_name="Google Public DNS (DoH)",
            source_url=source_url,
            data_status=DataStatus.NOT_FOUND,
            confidence="medium",
            summary=f"No A/AAAA/MX/NS/TXT records returned for {domain}.",
            data={},
        )

    def _query_ct(
        self, domain: str, http_client: httpx.Client, timeout: float
    ) -> OSINTFinding:
        url = f"https://crt.sh/?q={domain}&output=json"
        outcome, payload, err = safe_get_json(http_client, url, timeout=timeout)
        if outcome != "ok" or not isinstance(payload, list):
            return OSINTFinding(
                module=self.module_name,
                category="certificate_transparency",
                source_name="crt.sh Certificate Transparency",
                source_url=url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=(
                    f"No Certificate Transparency logs found for {domain}."
                    if outcome == "not_found"
                    else f"Certificate Transparency lookup unavailable: {err or 'invalid schema'}"
                ),
                data={"error": err} if err else {},
            )

        if len(payload) == 0:
            return OSINTFinding(
                module=self.module_name,
                category="certificate_transparency",
                source_name="crt.sh Certificate Transparency",
                source_url=url,
                data_status=DataStatus.NOT_FOUND,
                confidence="high",
                summary=f"Zero TLS certificates logged in crt.sh for {domain}.",
                data={"certificate_count": 0},
            )

        issuers: set[str] = set()
        san_names: set[str] = set()
        recent_certs: list[dict] = []
        for entry in payload[:25]:
            if not isinstance(entry, dict):
                continue
            if entry.get("issuer_name"):
                issuers.add(str(entry["issuer_name"]))
            if entry.get("name_value"):
                for name in str(entry["name_value"]).splitlines():
                    if name.strip():
                        san_names.add(name.strip().lower())
            recent_certs.append(
                {
                    "id": entry.get("id"),
                    "common_name": entry.get("common_name"),
                    "not_before": entry.get("not_before"),
                    "not_after": entry.get("not_after"),
                }
            )

        return OSINTFinding(
            module=self.module_name,
            category="certificate_transparency",
            source_name="crt.sh Certificate Transparency",
            source_url=url,
            data_status=DataStatus.FOUND,
            confidence="high",
            summary=f"Found {len(payload)} CT log entry/entries covering {len(san_names)} unique hostname(s).",
            data={
                "certificate_count": len(payload),
                "unique_issuers": sorted(issuers)[:10],
                "observed_names": sorted(san_names)[:30],
                "sample_certificates": recent_certs[:5],
            },
        )
