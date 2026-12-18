"""Intelligence Quality Engine, Evidence Verification, Planner & Entity Graph Builder.

Enforces Phase 2 & Phase 3 quality guarantees for CYBER INTEL AI:
- Per-finding canonical SHA-256 evidence integrity hash (`evidence_sha256`).
- Explicit distinction between `verified_fact`, `indicator`, and `hypothesis`.
- Source reliability grading (`A_authoritative`, `B_reliable`, `C_corroborated_community`, `D_unverified_open`).
- Match reasoning and false-positive controls (never confirming identity from username/email/phone/IP similarity alone).
- Duplicate evidence detection across runs within a case.
- Cross-source contradictory evidence detection within a case.
- Lawful Intelligence Planner (input -> validation -> planned modules & sources).
- Entity Relationship Graph extraction from source-backed findings.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlparse

from app.models import DataStatus, IdentifierType
from app.osint.base import OSINTFinding

# ---------------------------------------------------------------------------
# Classification & Source Reliability Policy Maps
# ---------------------------------------------------------------------------

AUTHORITATIVE_CATEGORIES = {
    "rdap_registration",
    "dns_records",
    "certificate_transparency",
    "ip_rdap",
    "reverse_dns",
    "email_syntax",
    "email_mx",
    "email_authentication_dns",
    "phone_numbering_metadata",
}

INDICATOR_CATEGORIES = {
    "ip_metadata_and_geo",
    "ip_reputation",
    "public_exposure_indicator",
    "username_public_profile",
    "web_http_metadata",
    "web_search",
    "threat_virustotal",
    "threat_alienvault_otx",
    "social_profile_url_analysis",
}

SOURCE_RELIABILITY_RULES: list[tuple[str, str]] = [
    ("rdap", "A_authoritative"),
    ("google public dns", "A_authoritative"),
    ("crt.sh", "A_authoritative"),
    ("itu-t", "A_authoritative"),
    ("rfc-5322", "A_authoritative"),
    ("github public", "B_reliable"),
    ("gitlab public", "B_reliable"),
    ("have i been pwned", "B_reliable"),
    ("virustotal", "B_reliable"),
    ("google custom search", "B_reliable"),
    ("public http", "B_reliable"),
    ("ipwho.is", "C_corroborated_community"),
    ("abuseipdb", "C_corroborated_community"),
    ("alienvault otx", "C_corroborated_community"),
]

FALSE_POSITIVE_GUARDRAILS: dict[str, list[str]] = {
    "username": [
        "A matching username on a public platform is an unverified indicator only; it does NOT confirm the same individual.",
        "Common handles are frequently reused by unrelated persons across platforms; corroborate via independent lawful evidence.",
    ],
    "social": [
        "Public social profile metadata or handle similarity alone does NOT confirm individual identity or account ownership.",
    ],
    "email": [
        "Email syntax, DNS records, or breach-index hits do NOT confirm inbox ownership or attribute an account to an individual.",
    ],
    "phone": [
        "ITU-T E.164 numbering metadata identifies country/numbering plan only; it does NOT confirm subscriber identity, SIM ownership, or physical location.",
    ],
    "ip": [
        "IP geolocation reflects approximate ISP/network routing only; shared CGNAT, VPNs, proxies, and hosting IPs cannot identify an individual.",
    ],
    "threat": [
        "Public threat/reputation indicators reflect historical or community reports and do NOT establish criminality or attribution.",
    ],
    "web": [
        "Public web metadata reflects server responses at retrieval time and may change or be served via CDN/shared hosting.",
    ],
    "domain": [
        "Domain registration, DNS, and CT records reflect technical infrastructure only; shared hosting or privacy-protected registrations do not confirm operator identity.",
    ],
}


def strip_provenance(data: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of finding data without internal `_provenance` metadata."""
    return {k: v for k, v in (data or {}).items() if k != "_provenance"}


def compute_finding_evidence_hash(
    *,
    module: str,
    category: str,
    source_name: str,
    source_url: str,
    data_status: str,
    summary: str,
    data: dict[str, Any],
) -> str:
    """Compute a deterministic SHA-256 integrity hash over canonical finding content."""
    payload = {
        "module": module,
        "category": category,
        "source_name": source_name,
        "source_url": source_url,
        "data_status": data_status,
        "summary": summary,
        "data": strip_provenance(data),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def classify_source_reliability(source_name: str) -> str:
    lower = (source_name or "").lower()
    for needle, tier in SOURCE_RELIABILITY_RULES:
        if needle in lower:
            return tier
    return "D_unverified_open"


def classify_evidence_type(category: str, data_status: DataStatus) -> str:
    """Strictly distinguish `verified_fact`, `indicator`, and `hypothesis`."""
    if data_status in (DataStatus.NOT_CONFIGURED, DataStatus.UNAVAILABLE, DataStatus.RATE_LIMITED):
        return "hypothesis"
    if category in AUTHORITATIVE_CATEGORIES:
        return "verified_fact"
    if category in INDICATOR_CATEGORIES:
        return "indicator"
    return "hypothesis"


def build_match_reasoning(finding: OSINTFinding, target: str) -> str:
    status_val = finding.data_status.value
    if status_val == "not_configured":
        return f"Provider '{finding.source_name}' is not configured server-side; no external query executed for '{target}'."
    if status_val == "unavailable":
        return f"Provider '{finding.source_name}' was unreachable or returned an invalid response for '{target}'; no inference made."
    if status_val == "rate_limited":
        return f"Provider '{finding.source_name}' enforced a rate limit while querying '{target}'; retry later."
    if status_val == "not_found":
        return f"Direct query to '{finding.source_name}' returned a negative finding (no record) for '{target}'."
    if finding.evidence_classification == "verified_fact":
        return (
            f"Exact technical record retrieved from authoritative public source '{finding.source_name}' "
            f"for target '{target}'."
        )
    return (
        f"Public indicator retrieved from '{finding.source_name}' matching query target '{target}'. "
        "Requires independent officer corroboration before attribution."
    )


def enrich_finding_quality(finding: OSINTFinding, target: str) -> OSINTFinding:
    """Populate classification, reliability, reasoning, false-positive guardrails, and SHA-256 hash."""
    finding.source_reliability = classify_source_reliability(finding.source_name)
    finding.evidence_classification = classify_evidence_type(finding.category, finding.data_status)

    # Calibrate confidence: never allow 'high' on username/social identity indicators or unconfigured/unavailable
    if finding.data_status in (DataStatus.UNAVAILABLE, DataStatus.RATE_LIMITED, DataStatus.NOT_CONFIGURED):
        finding.confidence = "informational"
    elif finding.module in ("username", "social") and finding.data_status == DataStatus.FOUND:
        finding.confidence = "low"

    finding.match_reasoning = build_match_reasoning(finding, target)
    warnings = list(FALSE_POSITIVE_GUARDRAILS.get(finding.module, []))
    if finding.evidence_classification == "indicator" and not warnings:
        warnings.append("Corroborate this indicator with independent authoritative sources.")
    finding.false_positive_warnings = warnings

    finding.evidence_sha256 = compute_finding_evidence_hash(
        module=finding.module,
        category=finding.category,
        source_name=finding.source_name,
        source_url=finding.source_url,
        data_status=finding.data_status.value,
        summary=finding.summary,
        data=finding.data,
    )
    return finding


def extract_provenance(finding_row: dict[str, Any]) -> dict[str, Any]:
    """Read persisted `_provenance` metadata from a DB finding row (backwards-compatible)."""
    raw_data = finding_row.get("data")
    if raw_data is None and "data_json" in finding_row:
        raw_data = json.loads(finding_row["data_json"] or "{}")
    raw_data = raw_data or {}
    prov = raw_data.get("_provenance")
    if isinstance(prov, dict) and prov.get("evidence_sha256"):
        return prov

    # Compute on the fly for legacy findings saved prior to Phase 2 quality enrichment
    ds = DataStatus(finding_row["data_status"])
    ev_hash = compute_finding_evidence_hash(
        module=finding_row["module"],
        category=finding_row["category"],
        source_name=finding_row["source_name"],
        source_url=finding_row["source_url"],
        data_status=finding_row["data_status"],
        summary=finding_row["summary"],
        data=raw_data,
    )
    return {
        "evidence_sha256": ev_hash,
        "evidence_classification": classify_evidence_type(finding_row["category"], ds),
        "source_reliability": classify_source_reliability(finding_row["source_name"]),
        "match_reasoning": f"Record retrieved from {finding_row['source_name']}.",
        "false_positive_warnings": list(FALSE_POSITIVE_GUARDRAILS.get(finding_row["module"], [])),
        "is_duplicate": False,
        "duplicate_of_finding_id": None,
    }


# ---------------------------------------------------------------------------
# Duplicate & Contradictory Evidence Analysis
# ---------------------------------------------------------------------------

def detect_contradictions(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detect cross-source or temporal contradictions across a case's findings."""
    contradictions: list[dict[str, Any]] = []
    by_cat: dict[str, list[dict[str, Any]]] = {}
    by_key: dict[tuple[str, str, str], list[dict[str, Any]]] = {}

    for f in findings:
        by_cat.setdefault(f["category"], []).append(f)
        key = (f["module"], f["category"], f["source_name"])
        by_key.setdefault(key, []).append(f)

    # 1. Temporal contradiction: same source returns both `found` and `not_found` across runs
    for (mod, cat, src), group in by_key.items():
        statuses = {g["data_status"] for g in group}
        if "found" in statuses and "not_found" in statuses:
            contradictions.append(
                {
                    "type": "temporal_state_change",
                    "severity": "medium",
                    "description": (
                        f"Source '{src}' ({mod}/{cat}) returned conflicting statuses (found vs not_found) "
                        "across different runs — indicates possible DNS/registration/profile state change."
                    ),
                    "finding_ids": [g["finding_id"] for g in group],
                }
            )

    # 2. Domain RDAP vs DNS existence contradiction
    rdap_list = by_cat.get("rdap_registration", [])
    dns_list = by_cat.get("dns_records", [])
    if rdap_list and dns_list:
        rdap = rdap_list[-1]
        dns = dns_list[-1]
        if rdap["data_status"] == "not_found" and dns["data_status"] == "found":
            contradictions.append(
                {
                    "type": "rdap_dns_mismatch",
                    "severity": "medium",
                    "description": "RDAP returned no registration record while public DNS returned active records.",
                    "finding_ids": [rdap["finding_id"], dns["finding_id"]],
                }
            )
        elif rdap["data_status"] == "found" and dns["data_status"] == "found":
            rdap_ns = {str(n).strip().lower().rstrip(".") for n in (rdap.get("data", {}).get("nameservers") or [])}
            dns_ns = {
                str(n).strip().lower().rstrip(".")
                for n in ((dns.get("data", {}).get("records") or {}).get("NS") or [])
            }
            if rdap_ns and dns_ns and rdap_ns.isdisjoint(dns_ns):
                contradictions.append(
                    {
                        "type": "nameserver_delegation_mismatch",
                        "severity": "high",
                        "description": (
                            f"RDAP nameservers ({sorted(rdap_ns)}) do not match live DNS NS records ({sorted(dns_ns)})."
                        ),
                        "finding_ids": [rdap["finding_id"], dns["finding_id"]],
                    }
                )

    # 3. IP Geolocation country vs IP RDAP allocation country mismatch
    geo_list = by_cat.get("ip_metadata_and_geo", [])
    ip_rdap_list = by_cat.get("ip_rdap", [])
    if geo_list and ip_rdap_list:
        geo = geo_list[-1]
        ip_rdap = ip_rdap_list[-1]
        if geo["data_status"] == "found" and ip_rdap["data_status"] == "found":
            geo_cc = str(geo.get("data", {}).get("approximate_country_code") or "").strip().upper()
            rdap_cc = str(ip_rdap.get("data", {}).get("country") or "").strip().upper()
            if geo_cc and rdap_cc and geo_cc != rdap_cc:
                contradictions.append(
                    {
                        "type": "ip_geo_rdap_country_mismatch",
                        "severity": "medium",
                        "description": (
                            f"IP routing geolocation country ({geo_cc}) differs from RIR RDAP allocation country ({rdap_cc}); "
                            "common with Anycast, CDNs, or leased IP blocks."
                        ),
                        "finding_ids": [geo["finding_id"], ip_rdap["finding_id"]],
                    }
                )

    # 4. Email MX vs SPF/DMARC presence mismatch
    mx_list = by_cat.get("email_mx", [])
    auth_list = by_cat.get("email_authentication_dns", [])
    if mx_list and auth_list:
        mx = mx_list[-1]
        auth = auth_list[-1]
        if mx["data_status"] == "not_found" and auth["data_status"] == "found":
            contradictions.append(
                {
                    "type": "email_mx_auth_mismatch",
                    "severity": "low",
                    "description": "Domain publishes SPF/DMARC/DKIM records without active MX mail exchanger records.",
                    "finding_ids": [mx["finding_id"], auth["finding_id"]],
                }
            )

    return contradictions


# ---------------------------------------------------------------------------
# Phase 3: Intelligence Planner
# ---------------------------------------------------------------------------

def infer_identifier_type(target: str) -> IdentifierType:
    val = target.strip()
    if re.match(r"^\+[1-9]\d{6,14}$", re.sub(r"[\s\-()]", "", val)):
        return IdentifierType.PHONE
    try:
        ipaddress.ip_address(val)
        return IdentifierType.IP_ADDRESS
    except ValueError:
        pass
    if re.match(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$", val):
        return IdentifierType.EMAIL
    if val.lower().startswith(("http://", "https://")):
        host = (urlparse(val).hostname or "").lower()
        if any(s in host for s in ("github.com", "gitlab.com", "x.com", "twitter.com", "instagram.com", "linkedin.com", "reddit.com", "youtube.com")):
            return IdentifierType.SOCIAL_URL
        return IdentifierType.DOMAIN
    if "." in val and re.match(r"^(?!-)[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$", val.rstrip(".")):
        return IdentifierType.DOMAIN
    if re.match(r"^@?[A-Za-z0-9._-]{2,64}$", val):
        return IdentifierType.USERNAME
    return IdentifierType.OTHER


def build_intelligence_plan(
    *,
    target: str,
    identifier_type: str | None,
    available_modules: list[dict[str, Any]],
) -> dict[str, Any]:
    """Validate input and produce an ordered, lawful OSINT collection plan."""
    cleaned = target.strip()
    if not cleaned:
        raise ValueError("Target identifier cannot be empty.")

    detected = infer_identifier_type(cleaned)
    effective_type = IdentifierType(identifier_type) if identifier_type else detected
    mod_map = {m["module"]: m for m in available_modules}

    routing: dict[IdentifierType, list[str]] = {
        IdentifierType.DOMAIN: ["domain", "web", "threat"],
        IdentifierType.IP_ADDRESS: ["ip", "threat"],
        IdentifierType.EMAIL: ["email", "domain"],
        IdentifierType.PHONE: ["phone"],
        IdentifierType.USERNAME: ["username", "social"],
        IdentifierType.SOCIAL_URL: ["social", "web"],
        IdentifierType.OTHER: ["web"],
    }
    recommended = routing.get(effective_type, ["web"])

    steps = []
    for idx, mod in enumerate(recommended, start=1):
        meta = mod_map.get(mod, {})
        steps.append(
            {
                "step": idx,
                "module": mod,
                "display_name": meta.get("display_name", mod),
                "implementation_status": meta.get("implementation_status", "adapter_ready"),
                "requires_api_key": meta.get("requires_api_key", []),
                "compliance_notice": meta.get("compliance_notice", ""),
            }
        )

    warnings = list(FALSE_POSITIVE_GUARDRAILS.get(recommended[0], []))
    if effective_type != detected:
        warnings.append(
            f"Declared identifier_type '{effective_type.value}' differs from auto-detected format '{detected.value}'; verify input before running."
        )

    return {
        "target": cleaned,
        "declared_identifier_type": effective_type.value,
        "detected_identifier_type": detected.value,
        "recommended_modules": recommended,
        "planned_steps": steps,
        "false_positive_guardrails": warnings,
        "workflow_stages": [
            "Input Validation",
            "Intelligence Planning",
            "Lawful Public Source Discovery",
            "Resilient Retrieval & Extraction",
            "Normalization & Evidence Hashing (SHA-256)",
            "Duplicate & Contradiction Analysis",
            "Officer Verification & Confidence Assessment",
            "Case Timeline, Entity Graph & Report Export",
        ],
    }


# ---------------------------------------------------------------------------
# Phase 3: Entity Relationship Graph Extractor
# ---------------------------------------------------------------------------

def build_case_relationship_graph(
    *,
    case_row: dict[str, Any],
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a normalized entity-relationship graph from source-backed case findings."""
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()

    def add_node(node_id: str, node_type: str, label: str, **extra: Any) -> str:
        if node_id not in nodes:
            nodes[node_id] = {"id": node_id, "type": node_type, "label": label, **extra}
        return node_id

    def add_edge(src: str, dst: str, relation: str, finding_id: str, classification: str, source_name: str) -> None:
        key = (src, dst, relation)
        if key in seen_edges or src == dst:
            return
        seen_edges.add(key)
        edges.append(
            {
                "source": src,
                "target": dst,
                "relation": relation,
                "finding_id": finding_id,
                "evidence_classification": classification,
                "source_name": source_name,
            }
        )

    root_val = str(case_row["identifier_value"]).strip()
    root_type = str(case_row["identifier_type"])
    root_id = add_node(f"{root_type}:{root_val.lower()}", root_type, root_val, is_case_target=True)

    for f in findings:
        if f.get("data_status") != "found":
            continue
        fid = f["finding_id"]
        src_name = f["source_name"]
        prov = extract_provenance(f)
        ev_cls = prov.get("evidence_classification", "indicator")
        data = strip_provenance(f.get("data") or {})
        cat = f["category"]

        if cat == "rdap_registration":
            dom = str(data.get("ldhName") or root_val).lower().rstrip(".")
            dom_id = add_node(f"domain:{dom}", "domain", dom)
            if dom_id != root_id:
                add_edge(root_id, dom_id, "references_domain", fid, ev_cls, src_name)
            if data.get("registrar"):
                reg = str(data["registrar"])
                reg_id = add_node(f"registrar:{reg.lower()}", "registrar", reg)
                add_edge(dom_id, reg_id, "registered_with", fid, ev_cls, src_name)
            for ns in (data.get("nameservers") or [])[:15]:
                ns_clean = str(ns).lower().rstrip(".")
                ns_id = add_node(f"nameserver:{ns_clean}", "nameserver", ns_clean)
                add_edge(dom_id, ns_id, "delegated_to_ns", fid, ev_cls, src_name)

        elif cat == "dns_records":
            recs = data.get("records") or {}
            for ip in (recs.get("A") or []) + (recs.get("AAAA") or []):
                ip_clean = str(ip).strip()
                ip_id = add_node(f"ip_address:{ip_clean}", "ip_address", ip_clean)
                add_edge(root_id, ip_id, "resolves_to", fid, ev_cls, src_name)
            for ns in (recs.get("NS") or [])[:15]:
                ns_clean = str(ns).lower().rstrip(".")
                ns_id = add_node(f"nameserver:{ns_clean}", "nameserver", ns_clean)
                add_edge(root_id, ns_id, "dns_nameserver", fid, ev_cls, src_name)
            for mx in (recs.get("MX") or [])[:10]:
                mx_host = str(mx).split()[-1].lower().rstrip(".")
                if mx_host:
                    mx_id = add_node(f"mail_host:{mx_host}", "mail_host", mx_host)
                    add_edge(root_id, mx_id, "mail_exchanger", fid, ev_cls, src_name)

        elif cat == "certificate_transparency":
            for san in (data.get("observed_names") or [])[:20]:
                san_clean = str(san).lower().rstrip(".")
                san_id = add_node(f"hostname:{san_clean}", "hostname", san_clean)
                add_edge(root_id, san_id, "ct_san_covers", fid, ev_cls, src_name)

        elif cat == "ip_metadata_and_geo":
            ip_val = str(data.get("ip") or root_val).strip()
            ip_id = add_node(f"ip_address:{ip_val}", "ip_address", ip_val)
            if data.get("asn"):
                asn_label = f"AS{data['asn']} ({data.get('isp') or data.get('org') or 'Network'})"
                asn_id = add_node(f"asn:{data['asn']}", "asn", asn_label)
                add_edge(ip_id, asn_id, "routed_via_asn", fid, ev_cls, src_name)

        elif cat == "reverse_dns":
            for ptr in (data.get("ptr_records") or [])[:10]:
                ptr_clean = str(ptr).lower().rstrip(".")
                ptr_id = add_node(f"hostname:{ptr_clean}", "hostname", ptr_clean)
                add_edge(root_id, ptr_id, "reverse_dns_ptr", fid, ev_cls, src_name)

        elif cat == "email_syntax":
            dom = str(data.get("domain") or "").lower().rstrip(".")
            if dom:
                dom_id = add_node(f"domain:{dom}", "domain", dom)
                add_edge(root_id, dom_id, "email_domain", fid, ev_cls, src_name)

        elif cat == "email_mx":
            for mx in (data.get("mx_records") or [])[:10]:
                mx_host = str(mx).split()[-1].lower().rstrip(".")
                if mx_host:
                    mx_id = add_node(f"mail_host:{mx_host}", "mail_host", mx_host)
                    add_edge(root_id, mx_id, "mail_exchanger", fid, ev_cls, src_name)

        elif cat == "username_public_profile":
            platform = str(data.get("platform") or "public_platform")
            profile_url = str(data.get("profile_url") or f.get("source_url") or "")
            if profile_url:
                p_id = add_node(f"public_profile:{platform}:{profile_url}", "public_profile", f"{platform}: {data.get('username') or root_val}", url=profile_url)
                add_edge(root_id, p_id, "possible_public_profile_indicator", fid, ev_cls, src_name)

    contradictions = detect_contradictions(findings)
    return {
        "case_id": case_row["case_id"],
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": list(nodes.values()),
        "edges": edges,
        "contradictions": contradictions,
    }
