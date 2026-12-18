"""Cross-Source Evidence Correlation Engine.

Capabilities:
  - Deterministic deduplication by (source_tool, entity_type, entity_value, raw_reference_hash).
  - Independent-source corroboration scoring (never double-counting the same tool).
  - Contradiction detection across independent sources (malicious vs benign verdicts,
    conflicting ASN/country/registrar attributions).
  - Evidence-backed relationship extraction with originating_evidence_id, supporting
    sources, observation timestamps, confidence, and contradiction notes.
  - Strict Law-Enforcement Attribution Guardrail: NEVER auto-confirms human identity
    from username, profile URL, email, or image overlap.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Optional

from app.intel.schema import NormalizedEvidenceRecord

IDENTITY_OVERLAP_TYPES = frozenset({"username", "profile_url", "email", "phone"})


@dataclass
class CorrelatedRelationship:
    source_entity_type: str
    source_entity_value: str
    target_entity_type: str
    target_entity_value: str
    relationship_type: str
    originating_evidence_id: str
    supporting_sources: list[str]
    observed_at: str
    confidence_score: float
    verification_status: str
    contradiction_notes: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class CorrelationResult:
    deduplicated_evidence: list[NormalizedEvidenceRecord]
    duplicate_count: int
    corroborated_entities: list[dict[str, Any]]
    contradictions: list[dict[str, Any]]
    relationships: list[CorrelatedRelationship]


_UPSTREAM_ALIASES: dict[str, str] = {
    "crt": "crtsh",
    "crt.sh": "crtsh",
    "crtsh": "crtsh",
    "certspotter": "certspotter",
    "virustotal": "virustotal",
    "virustotal_v3_get_observable": "virustotal",
    "vt": "virustotal",
    "shodan": "shodan",
    "abuseipdb": "abuseipdb",
    "urlscan": "urlscan",
    "urlscanio": "urlscan",
    "otx": "otx",
    "alienvault": "otx",
    "alienvault_otx": "otx",
    "greynoise": "greynoise",
    "hackertarget": "hackertarget",
    "wayback": "wayback",
    "waybackmachine": "wayback",
    "rdap": "rdap",
    "whois": "whois",
    "dns": "dns",
    "dns_resolve": "dns",
}


def _normalize_upstream_token(raw: str) -> Optional[str]:
    tok = (raw or "").strip().lower().replace("-", "_").replace(" ", "_")
    if not tok:
        return None
    if tok in _UPSTREAM_ALIASES:
        return _UPSTREAM_ALIASES[tok]
    for prefix, canonical in (
        ("virustotal", "virustotal"),
        ("crtsh", "crtsh"),
        ("crt_sh", "crtsh"),
        ("shodan", "shodan"),
        ("abuseipdb", "abuseipdb"),
        ("urlscan", "urlscan"),
        ("alienvault", "otx"),
        ("greynoise", "greynoise"),
        ("hackertarget", "hackertarget"),
    ):
        if tok.startswith(prefix):
            return canonical
    return None


def _source_family(source_tool: str) -> str:
    """Group sub-modules under their platform/provider."""
    return (source_tool or "unknown").split(":")[0].strip().lower()


def _independent_origin_units(ev: NormalizedEvidenceRecord) -> set[str]:
    """Identify canonical underlying upstream data origin(s) for an evidence record.

    Prevents corroboration inflation when two different wrappers (e.g. `osint:domain:crtsh`,
    `subfinder` citing `crtsh`, or `bbot:crt`) relay the exact same upstream provider.
    """
    origins: set[str] = set()
    meta = ev.metadata or {}

    # 1. Inspect explicit passive_sources / analyzer / bbot_module / upstream_source metadata
    for src in (meta.get("passive_sources") or []):
        norm = _normalize_upstream_token(str(src))
        if norm:
            origins.add(f"upstream:{norm}")
    for key in ("bbot_module", "analyzer", "upstream_source", "provider"):
        val = meta.get(key)
        if val:
            norm = _normalize_upstream_token(str(val))
            if norm:
                origins.add(f"upstream:{norm}")

    # 2. Inspect source_tool segments (e.g. osint:domain:crtsh -> upstream:crtsh)
    parts = [p.strip().lower() for p in (ev.source_tool or "").split(":") if p.strip()]
    for seg in parts[1:]:
        norm = _normalize_upstream_token(seg)
        if norm:
            origins.add(f"upstream:{norm}")

    if origins:
        return origins
    return {f"platform:{_source_family(ev.source_tool)}"}


def _extract_verdict(ev: NormalizedEvidenceRecord) -> Optional[str]:
    meta = ev.metadata or {}
    if meta.get("malicious") is True:
        return "malicious"
    verdict = str(meta.get("verdict") or "").strip().lower()
    if verdict in ("malicious", "phishing", "malware", "suspicious"):
        return "malicious"
    if verdict in ("clean", "benign", "harmless", "safe"):
        return "benign"
    raw = meta.get("raw_report") or meta.get("raw_data") or {}
    if isinstance(raw, dict):
        if raw.get("malicious") is True:
            return "malicious"
        if raw.get("malicious") is False and str(raw.get("verdict", "")).lower() in ("clean", "benign", "harmless"):
            return "benign"
    return None


def _extract_geo_or_asn(ev: NormalizedEvidenceRecord) -> tuple[Optional[str], Optional[str]]:
    meta = ev.metadata or {}
    raw = meta.get("raw_data") or meta.get("raw_report") or {}
    if not isinstance(raw, dict):
        return None, None
    country = raw.get("country") or raw.get("country_code") or raw.get("countryCode")
    asn = raw.get("asn") or raw.get("as")
    return (
        str(country).strip().upper() if country else None,
        str(asn).strip().upper() if asn else None,
    )


def correlate_evidence(
    *,
    target_type: str,
    target_value: str,
    evidence_items: list[NormalizedEvidenceRecord],
) -> CorrelationResult:
    """Correlate normalized evidence across independent sources."""
    # 1. Deduplicate identical raw evidence hashes from the same source tool
    seen_keys: set[tuple[str, str, str, str]] = set()
    deduped: list[NormalizedEvidenceRecord] = []
    duplicate_count = 0

    for ev in evidence_items:
        key = (
            ev.source_tool.lower(),
            ev.observed_entity_type.lower(),
            ev.observed_entity_value.strip().lower(),
            ev.raw_reference_hash,
        )
        if key in seen_keys:
            duplicate_count += 1
            continue
        seen_keys.add(key)
        deduped.append(ev)

    # 2. Group by canonical observed entity
    by_entity: dict[tuple[str, str], list[NormalizedEvidenceRecord]] = defaultdict(list)
    for ev in deduped:
        ent_key = (ev.observed_entity_type.lower(), ev.observed_entity_value.strip().lower())
        by_entity[ent_key].append(ev)

    corroborated_entities: list[dict[str, Any]] = []
    contradictions: list[dict[str, Any]] = []

    for (etype, eval_norm), group in by_entity.items():
        # Collapse identical raw_reference_hash copies across wrappers before counting origins
        unique_by_raw_hash: dict[str, NormalizedEvidenceRecord] = {}
        for e in group:
            unique_by_raw_hash.setdefault(e.raw_reference_hash, e)
        origin_units: set[str] = set()
        for e in unique_by_raw_hash.values():
            origin_units.update(_independent_origin_units(e))
        independent_origins = sorted(origin_units)
        families = sorted({_source_family(e.source_tool) for e in group})
        verdicts: dict[str, set[str]] = defaultdict(set)
        countries: dict[str, set[str]] = defaultdict(set)
        asns: dict[str, set[str]] = defaultdict(set)

        for e in group:
            fam = _source_family(e.source_tool)
            v = _extract_verdict(e)
            if v:
                verdicts[v].add(fam)
            c, a = _extract_geo_or_asn(e)
            if c:
                countries[c].add(fam)
            if a:
                asns[a].add(fam)

        entity_contradictions: list[str] = []
        if "malicious" in verdicts and "benign" in verdicts:
            msg = (
                f"Conflicting threat verdict for {etype} '{eval_norm}': "
                f"malicious={sorted(verdicts['malicious'])} vs benign={sorted(verdicts['benign'])}."
            )
            entity_contradictions.append(msg)
            contradictions.append(
                {
                    "entity_type": etype,
                    "entity_value": eval_norm,
                    "contradiction_type": "verdict_conflict",
                    "description": msg,
                    "evidence_ids": [e.evidence_id for e in group],
                    "sources": families,
                }
            )
        if len(countries) > 1:
            msg = (
                f"Conflicting country attribution for {etype} '{eval_norm}': "
                f"{ {k: sorted(v) for k, v in countries.items()} }."
            )
            entity_contradictions.append(msg)
            contradictions.append(
                {
                    "entity_type": etype,
                    "entity_value": eval_norm,
                    "contradiction_type": "geo_conflict",
                    "description": msg,
                    "evidence_ids": [e.evidence_id for e in group],
                    "sources": families,
                }
            )
        if len(asns) > 1:
            msg = (
                f"Conflicting ASN attribution for {etype} '{eval_norm}': "
                f"{ {k: sorted(v) for k, v in asns.items()} }."
            )
            entity_contradictions.append(msg)
            contradictions.append(
                {
                    "entity_type": etype,
                    "entity_value": eval_norm,
                    "contradiction_type": "asn_conflict",
                    "description": msg,
                    "evidence_ids": [e.evidence_id for e in group],
                    "sources": families,
                }
            )

        # Apply contradiction flags OR multi-source corroboration boost
        if entity_contradictions:
            for e in group:
                for flag in entity_contradictions:
                    if flag not in e.contradiction_flags:
                        e.contradiction_flags.append(flag)
                e.verification_status = "disputed"
                e.classification = "contradictory_evidence"
                e.false_positive_risk = "high"
                e.confidence_score = min(e.confidence_score, 0.45)
        elif len(independent_origins) >= 2:
            # Independent corroboration across >=2 truly distinct upstream origins
            is_identity_overlap = etype in IDENTITY_OVERLAP_TYPES and target_type in IDENTITY_OVERLAP_TYPES
            for e in group:
                if is_identity_overlap:
                    # STRICT GUARDRAIL: never auto-confirm human identity from handle/profile overlap
                    e.verification_status = "unverified"
                    e.classification = "analytical_hypothesis"
                    e.confidence_score = min(0.65, max(e.confidence_score, 0.50))
                else:
                    if e.classification != "verified_fact":
                        e.classification = "corroborated_indicator"
                        e.verification_status = "corroborated"
                    e.confidence_score = min(
                        0.95,
                        round(max(e.confidence_score, 0.72) + 0.08 * (len(independent_origins) - 1), 3),
                    )
                    e.false_positive_risk = "low"
            corroborated_entities.append(
                {
                    "entity_type": etype,
                    "entity_value": eval_norm,
                    "supporting_source_families": families,
                    "independent_origins": independent_origins,
                    "evidence_ids": [e.evidence_id for e in group],
                    "identity_guardrail_applied": is_identity_overlap,
                }
            )

    # 3. Build evidence-backed relationships (root target -> observed entities)
    relationships: list[CorrelatedRelationship] = []
    rel_seen: set[tuple[str, str, str]] = set()
    root_val = target_value.strip().lower()

    for (etype, eval_norm), group in by_entity.items():
        if etype == target_type and eval_norm == root_val:
            continue
        primary = group[0]
        sources = sorted({e.source_tool for e in group})
        contrad_notes = sorted({c for e in group for c in e.contradiction_flags})

        # Determine relationship semantics with strict human-identity guardrail
        if etype == "subdomain":
            rel_type = "has_subdomain"
        elif etype == "ip":
            rel_type = "resolves_to_ip"
        elif etype == "asn":
            rel_type = "announced_by_asn"
        elif etype == "vulnerability":
            rel_type = "exposes_finding"
        elif etype in IDENTITY_OVERLAP_TYPES or target_type in IDENTITY_OVERLAP_TYPES:
            rel_type = "possible_alias_overlap"
        else:
            rel_type = "observed_associated_with"

        rel_key = (etype, eval_norm, rel_type)
        if rel_key in rel_seen:
            continue
        rel_seen.add(rel_key)

        is_alias = rel_type == "possible_alias_overlap"
        verif = (
            "disputed"
            if contrad_notes
            else ("unverified" if is_alias else primary.verification_status)
        )
        conf = min(0.55, primary.confidence_score) if is_alias else max(e.confidence_score for e in group)
        rel_meta: dict[str, Any] = {
            "evidence_ids": [e.evidence_id for e in group],
            "supporting_source_count": len(sources),
        }
        if is_alias:
            rel_meta["attribution_guardrail"] = (
                "Lead only: handle, profile, email, or phone overlap does NOT automatically "
                "confirm same human identity without independent lawful corroboration."
            )

        relationships.append(
            CorrelatedRelationship(
                source_entity_type=target_type,
                source_entity_value=root_val,
                target_entity_type=etype,
                target_entity_value=eval_norm,
                relationship_type=rel_type,
                originating_evidence_id=primary.evidence_id,
                supporting_sources=sources,
                observed_at=primary.collected_at,
                confidence_score=round(conf, 3),
                verification_status=verif,
                contradiction_notes=contrad_notes,
                metadata=rel_meta,
            )
        )

    return CorrelationResult(
        deduplicated_evidence=deduped,
        duplicate_count=duplicate_count,
        corroborated_entities=corroborated_entities,
        contradictions=contradictions,
        relationships=relationships,
    )
