"""Module B — Live Email Intelligence (Syntax, MX, SPF, DKIM, DMARC, optional HIBP exposure check)."""

from __future__ import annotations

import re
from urllib.parse import quote

import httpx

from app.config import Settings
from app.models import DataStatus
from app.osint.base import OSINTAdapter, OSINTFinding, safe_get_json, status_from_outcome

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$")
COMMON_DKIM_SELECTORS = ("google", "default", "selector1", "selector2", "k1")
DISPOSABLE_DOMAINS = {
    "mailinator.com",
    "guerrillamail.com",
    "guerrillamail.net",
    "guerrillamail.org",
    "sharklasers.com",
    "grr.la",
    "tempmail.com",
    "temp-mail.org",
    "10minutemail.com",
    "10minutemail.net",
    "yopmail.com",
    "yopmail.fr",
    "yopmail.net",
    "trashmail.com",
    "trashmail.me",
    "maildrop.cc",
    "dispostable.com",
    "getnada.com",
    "nada.email",
    "mohmal.com",
    "throwawaymail.com",
    "fakeinbox.com",
    "mintemail.com",
    "mailnesia.com",
    "mytemp.email",
    "tempail.com",
    "burnermail.io",
    "emailondeck.com",
    "getairmail.com",
    "inboxbear.com",
    "moakt.com",
    "spamgourmet.com",
}


def validate_email_target(raw: str) -> tuple[str, str]:
    cleaned = raw.strip().lower()
    if not EMAIL_RE.match(cleaned):
        raise ValueError(f"Invalid email address format: '{raw}'")
    _, domain = cleaned.split("@", 1)
    return cleaned, domain


def _parse_dmarc_policy(dmarc_records: list[str]) -> str | None:
    for rec in dmarc_records:
        m = re.search(r"\bp=(none|quarantine|reject)\b", rec, re.IGNORECASE)
        if m:
            return m.group(1).lower()
    return None


def _parse_spf_qualifier(spf_records: list[str]) -> str | None:
    for rec in spf_records:
        m = re.search(r"([~\-\+\?])all\b", rec, re.IGNORECASE)
        if m:
            return f"{m.group(1)}all"
    return None


class EmailOSINTAdapter(OSINTAdapter):
    module_name = "email"
    display_name = "Email Intelligence"
    implementation_status = "live"
    requires_api_key = ["HIBP_API_KEY (optional, paid Have I Been Pwned API key for breach index)"]
    free_tier_notes = (
        "Syntax, MX, SPF, DKIM, and DMARC checks use free Google Public DNS (DoH). "
        "Have I Been Pwned v3 breach lookup requires a paid HIBP API key (server-side HIBP_API_KEY)."
    )
    compliance_notice = (
        "Never retrieves passwords, private inbox contents, or stolen credentials."
    )

    def run(
        self,
        target: str,
        http_client: httpx.Client,
        settings: Settings,
    ) -> list[OSINTFinding]:
        email, domain = validate_email_target(target)
        timeout = settings.osint_http_timeout_seconds
        return [
            self._syntax_and_domain_info(email, domain),
            self._query_mx(domain, http_client, timeout),
            self._query_spf_dmarc_dkim(domain, http_client, timeout),
            self._query_hibp(email, http_client, settings, timeout),
        ]

    def _syntax_and_domain_info(self, email: str, domain: str) -> OSINTFinding:
        is_disposable = domain in DISPOSABLE_DOMAINS
        return OSINTFinding(
            module=self.module_name,
            category="email_syntax",
            source_name="RFC-5322 Local Validator",
            source_url="https://datatracker.ietf.org/doc/html/rfc5322",
            data_status=DataStatus.FOUND,
            confidence="high",
            summary=(
                f"Valid email syntax on domain '{domain}'"
                + (" (known disposable email provider)." if is_disposable else ".")
            ),
            data={"domain": domain, "is_known_disposable_domain": is_disposable},
        )

    def _query_mx(
        self, domain: str, http_client: httpx.Client, timeout: float
    ) -> OSINTFinding:
        url = f"https://dns.google/resolve?name={domain}&type=MX"
        outcome, payload, err = safe_get_json(
            http_client,
            "https://dns.google/resolve",
            params={"name": domain, "type": "MX"},
            timeout=timeout,
        )
        if outcome != "ok" or not isinstance(payload, dict):
            return OSINTFinding(
                module=self.module_name,
                category="email_mx",
                source_name="Google Public DNS (MX)",
                source_url=url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=f"MX lookup unavailable for {domain}: {err or 'invalid schema'}",
                data={"error": err} if err else {},
            )
        answers = payload.get("Answer") or []
        mx_records = [str(a.get("data")) for a in answers if isinstance(a, dict) and a.get("data")]
        if not mx_records:
            return OSINTFinding(
                module=self.module_name,
                category="email_mx",
                source_name="Google Public DNS (MX)",
                source_url=url,
                data_status=DataStatus.NOT_FOUND,
                confidence="high",
                summary=f"No MX mail exchanger records found for {domain}.",
                data={"mx_records": []},
            )
        return OSINTFinding(
            module=self.module_name,
            category="email_mx",
            source_name="Google Public DNS (MX)",
            source_url=url,
            data_status=DataStatus.FOUND,
            confidence="high",
            summary=f"Found {len(mx_records)} MX record(s) for {domain}.",
            data={"mx_records": mx_records},
        )

    def _query_spf_dmarc_dkim(
        self, domain: str, http_client: httpx.Client, timeout: float
    ) -> OSINTFinding:
        base_url = "https://dns.google/resolve"
        spf_records: list[str] = []
        dmarc_records: list[str] = []
        dkim_found: dict[str, list[str]] = {}
        errors: list[str] = []

        # SPF (TXT on root domain)
        outcome, payload, err = safe_get_json(
            http_client, base_url, params={"name": domain, "type": "TXT"}, timeout=timeout
        )
        if outcome == "ok" and isinstance(payload, dict):
            for a in payload.get("Answer") or []:
                val = str(a.get("data", "")).strip('"')
                if val.lower().startswith("v=spf1"):
                    spf_records.append(val)
        elif outcome != "not_found":
            errors.append(f"SPF: {err or outcome}")

        # DMARC (TXT on _dmarc.<domain>)
        outcome, payload, err = safe_get_json(
            http_client, base_url, params={"name": f"_dmarc.{domain}", "type": "TXT"}, timeout=timeout
        )
        if outcome == "ok" and isinstance(payload, dict):
            for a in payload.get("Answer") or []:
                val = str(a.get("data", "")).strip('"')
                if val.lower().startswith("v=dmarc1"):
                    dmarc_records.append(val)
        elif outcome != "not_found":
            errors.append(f"DMARC: {err or outcome}")

        # DKIM (common public selectors)
        for sel in COMMON_DKIM_SELECTORS:
            qname = f"{sel}._domainkey.{domain}"
            outcome, payload, _ = safe_get_json(
                http_client, base_url, params={"name": qname, "type": "TXT"}, timeout=timeout
            )
            if outcome == "ok" and isinstance(payload, dict):
                vals = [
                    str(a.get("data", "")).strip('"')
                    for a in (payload.get("Answer") or [])
                    if isinstance(a, dict) and "v=dkim1" in str(a.get("data", "")).lower()
                ]
                if vals:
                    dkim_found[sel] = vals

        source_url = f"{base_url}?name=_dmarc.{domain}&type=TXT"
        if not spf_records and not dmarc_records and not dkim_found and errors:
            return OSINTFinding(
                module=self.module_name,
                category="email_authentication_dns",
                source_name="Google Public DNS (SPF/DKIM/DMARC)",
                source_url=source_url,
                data_status=DataStatus.UNAVAILABLE,
                confidence="informational",
                summary=f"SPF/DKIM/DMARC checks unavailable for {domain}.",
                data={"errors": errors},
            )

        dmarc_policy = _parse_dmarc_policy(dmarc_records)
        spf_qualifier = _parse_spf_qualifier(spf_records)
        any_present = bool(spf_records or dmarc_records or dkim_found)
        return OSINTFinding(
            module=self.module_name,
            category="email_authentication_dns",
            source_name="Google Public DNS (SPF/DKIM/DMARC)",
            source_url=source_url,
            data_status=DataStatus.FOUND if any_present else DataStatus.NOT_FOUND,
            confidence="high",
            summary=(
                f"SPF: {'present' + (f' ({spf_qualifier})' if spf_qualifier else '') if spf_records else 'none'} | "
                f"DMARC: {'present' + (f' (p={dmarc_policy})' if dmarc_policy else '') if dmarc_records else 'none'} | "
                f"DKIM selectors detected: {', '.join(dkim_found.keys()) or 'none (common selectors)'}."
            ),
            data={
                "spf_records": spf_records,
                "spf_qualifier": spf_qualifier,
                "dmarc_records": dmarc_records,
                "dmarc_policy": dmarc_policy,
                "dkim_selectors_checked": list(COMMON_DKIM_SELECTORS),
                "dkim_found": dkim_found,
                "partial_errors": errors,
            },
        )

    def _query_hibp(
        self, email: str, http_client: httpx.Client, settings: Settings, timeout: float
    ) -> OSINTFinding:
        source_url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}"
        if not settings.hibp_api_key:
            return OSINTFinding(
                module=self.module_name,
                category="public_exposure_indicator",
                source_name="Have I Been Pwned v3",
                source_url="https://haveibeenpwned.com/API/Key",
                data_status=DataStatus.NOT_CONFIGURED,
                confidence="informational",
                summary=(
                    "Public breach-index check not configured. Set server-side HIBP_API_KEY "
                    "(paid HIBP subscription) to query breach exposure indicators."
                ),
                data={"required_env": "HIBP_API_KEY"},
            )

        outcome, payload, err = safe_get_json(
            http_client,
            source_url,
            params={"truncateResponse": "true"},
            headers={"hibp-api-key": settings.hibp_api_key},
            timeout=timeout,
        )
        if outcome == "not_found":
            return OSINTFinding(
                module=self.module_name,
                category="public_exposure_indicator",
                source_name="Have I Been Pwned v3",
                source_url=source_url,
                data_status=DataStatus.NOT_FOUND,
                confidence="high",
                summary="No public breach exposure records indexed for this email in HIBP.",
                data={"breach_count": 0},
            )
        if outcome != "ok" or not isinstance(payload, list):
            return OSINTFinding(
                module=self.module_name,
                category="public_exposure_indicator",
                source_name="Have I Been Pwned v3",
                source_url=source_url,
                data_status=status_from_outcome(outcome),
                confidence="informational",
                summary=f"HIBP breach-index lookup unavailable: {err or 'invalid schema'}",
                data={"error": err} if err else {},
            )

        names = [str(b.get("Name")) for b in payload if isinstance(b, dict) and b.get("Name")]
        return OSINTFinding(
            module=self.module_name,
            category="public_exposure_indicator",
            source_name="Have I Been Pwned v3",
            source_url=source_url,
            data_status=DataStatus.FOUND,
            confidence="high",
            summary=f"Email appears in {len(names)} public breach index record(s) (metadata only, no credentials).",
            data={"breach_count": len(names), "breach_names": names[:30]},
        )
