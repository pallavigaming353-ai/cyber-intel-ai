"""Transparent Entity Correlation Engine, Relationship Graph, and Timeline Builder.

Attribution Safeguards:
- NEVER labels an individual a criminal or suspect.
- Clearly separates `confirmed_exact`, `corroborated`, and `possible_lead` links.
- Explicitly explains WHY two entities are linked and records limitations
  (shared hosting, CDNs, public email providers, or matching usernames do NOT prove ownership).
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from app.audit import normalize_audit_timestamp
from app.database import Database, utc_now_iso

_RELATION_EXPLANATIONS: dict[str, tuple[str, str, str]] = {
    "resolves_to": (
        "corroborated",
        "DNS A/AAAA record directly maps this domain to the observed IP address.",
        "Shared hosting, reverse proxies, and CDN IPs do NOT imply common ownership.",
    ),
    "uses_nameserver": (
        "corroborated",
        "Authoritative RDAP/DNS delegation lists this nameserver for the domain.",
        "Shared DNS providers (e.g. Cloudflare, AWS Route53) do NOT imply common ownership.",
    ),
    "uses_mail_server": (
        "corroborated",
        "DNS MX record routes mail for this domain to the listed exchanger.",
        "Shared mail services (e.g. Google Workspace, Microsoft 365) do NOT imply common ownership.",
    ),
    "has_subdomain": (
        "corroborated",
        "Public Certificate Transparency log recorded a certificate for this hostname under the parent domain.",
        "Historical CT certificates may refer to decommissioned hosts.",
    ),
    "uses_domain": (
        "confirmed_exact",
        "Deterministic extraction of domain component from the email address.",
        "Public webmail domains (e.g. gmail.com) do NOT link accounts together.",
    ),
    "announced_by_asn": (
        "corroborated",
        "Public BGP/IP lookup attributes this IP address to the listed Autonomous System.",
        "Cloud/ISP ASNs host millions of unrelated customers.",
    ),
    "possible_profile_match": (
        "possible_lead",
        "Exact username string matched a public profile URL on an external platform.",
        "WEAK CORRELATION: reused usernames do NOT prove same human identity or common ownership.",
    ),
}


def _upsert_entity(
    conn: Any,
    *,
    case_id: str,
    entity_type: str,
    raw_value: str,
    provider_name: str,
    seen_at: str,
) -> str:
    canonical = raw_value.strip().lower()
    existing = conn.execute(
        """
        SELECT id, observation_count, source_providers_json
        FROM intel_entities
        WHERE case_id = ? AND entity_type = ? AND canonical_value = ?
        """,
        (case_id, entity_type, canonical),
    ).fetchone()
    if existing:
        provs = set(json.loads(existing["source_providers_json"] or "[]"))
        provs.add(provider_name)
        conn.execute(
            """
            UPDATE intel_entities
            SET observation_count = observation_count + 1,
                source_providers_json = ?,
                last_seen_at = ?
            WHERE id = ?
            """,
            (json.dumps(sorted(provs)), seen_at, existing["id"]),
        )
        return str(existing["id"])

    ent_id = str(uuid.uuid4())
    conn.execute(
        """
        INSERT INTO intel_entities (
            id, case_id, entity_type, canonical_value, display_label,
            observation_count, source_providers_json, first_seen_at, last_seen_at
        ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
        """,
        (
            ent_id,
            case_id,
            entity_type,
            canonical,
            raw_value.strip()[:160],
            json.dumps([provider_name]),
            seen_at,
            seen_at,
        ),
    )
    return ent_id


def _upsert_relationship(
    conn: Any,
    *,
    case_id: str,
    src_id: str,
    dst_id: str,
    relation_type: str,
    provider_name: str,
    observation_id: str,
    observed_at: str,
) -> None:
    if src_id == dst_id:
        return
    strength, explanation, limitations = _RELATION_EXPLANATIONS.get(
        relation_type,
        (
            "possible_lead",
            f"Linked via provider observation ({relation_type}).",
            "Verify independently before drawing conclusions.",
        ),
    )
    existing = conn.execute(
        """
        SELECT id, supporting_providers_json, supporting_observation_ids_json, match_strength
        FROM intel_relationships
        WHERE case_id = ? AND src_entity_id = ? AND dst_entity_id = ? AND relation_type = ?
        """,
        (case_id, src_id, dst_id, relation_type),
    ).fetchone()
    if existing:
        provs = set(json.loads(existing["supporting_providers_json"] or "[]"))
        obs_ids = set(json.loads(existing["supporting_observation_ids_json"] or "[]"))
        provs.add(provider_name)
        obs_ids.add(observation_id)
        # Upgrade possible_lead -> corroborated only if >= 2 independent non-mock providers agree
        next_strength = existing["match_strength"]
        if len(provs) >= 2 and next_strength == "possible_lead" and relation_type != "possible_profile_match":
            next_strength = "corroborated"
        rationale = f"Supported by {len(provs)} source(s): {', '.join(sorted(provs))}."
        conn.execute(
            """
            UPDATE intel_relationships
            SET supporting_providers_json = ?,
                supporting_observation_ids_json = ?,
                match_strength = ?,
                confidence_rationale = ?
            WHERE id = ?
            """,
            (
                json.dumps(sorted(provs)),
                json.dumps(sorted(obs_ids)),
                next_strength,
                rationale,
                existing["id"],
            ),
        )
        return

    rel_id = str(uuid.uuid4())
    conn.execute(
        """
        INSERT INTO intel_relationships (
            id, case_id, src_entity_id, dst_entity_id, relation_type,
            match_strength, confidence_rationale, explanation,
            supporting_providers_json, supporting_observation_ids_json,
            limitations, first_observed_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            rel_id,
            case_id,
            src_id,
            dst_id,
            relation_type,
            strength,
            f"Observed by {provider_name} ({strength}).",
            explanation,
            json.dumps([provider_name]),
            json.dumps([observation_id]),
            limitations,
            observed_at,
        ),
    )


def correlate_observation(
    conn: Any,
    *,
    case_id: str,
    run_id: str,
    observation_id: str,
    identifier_type: str,
    target_value: str,
    obs: Any,
) -> None:
    """Persist correlated entities, explainable relationships, and timeline events for one observation."""
    seen_at = obs.retrieved_at or utc_now_iso()
    root_id = _upsert_entity(
        conn,
        case_id=case_id,
        entity_type=identifier_type,
        raw_value=target_value,
        provider_name=obs.provider_name,
        seen_at=seen_at,
    )
    obs_ent_id = _upsert_entity(
        conn,
        case_id=case_id,
        entity_type=obs.entity_type,
        raw_value=obs.entity_value,
        provider_name=obs.provider_name,
        seen_at=seen_at,
    )

    relation = obs.normalized.get("relation") if isinstance(obs.normalized, dict) else None
    if relation and isinstance(relation, str):
        _upsert_relationship(
            conn,
            case_id=case_id,
            src_id=root_id,
            dst_id=obs_ent_id,
            relation_type=relation,
            provider_name=obs.provider_name,
            observation_id=observation_id,
            observed_at=seen_at,
        )

    # Record timeline event (historical event_time if available, otherwise retrieval time)
    event_time = obs.event_time or seen_at
    conn.execute(
        """
        INSERT INTO timeline_events (
            id, case_id, run_id, observation_id, event_time,
            event_type, source_name, summary, confidence, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(uuid.uuid4()),
            case_id,
            run_id,
            observation_id,
            event_time,
            obs.observation_type,
            obs.source_name,
            obs.summary[:500],
            obs.confidence,
            json.dumps(
                {
                    "provider_name": obs.provider_name,
                    "source_type": obs.source_type,
                    "data_status": obs.data_status,
                    "entity_type": obs.entity_type,
                    "entity_value": obs.entity_value,
                },
                sort_keys=True,
            ),
        ),
    )


def get_case_graph(db: Database, case_id: str) -> dict[str, Any]:
    with db.connection() as conn:
        ent_rows = conn.execute(
            "SELECT * FROM intel_entities WHERE case_id = ? ORDER BY last_seen_at DESC",
            (case_id,),
        ).fetchall()
        rel_rows = conn.execute(
            "SELECT * FROM intel_relationships WHERE case_id = ? ORDER BY first_observed_at DESC",
            (case_id,),
        ).fetchall()

    nodes = [
        {
            "id": r["id"],
            "entity_type": r["entity_type"],
            "canonical_value": r["canonical_value"],
            "label": r["display_label"],
            "observation_count": int(r["observation_count"]),
            "source_providers": json.loads(r["source_providers_json"] or "[]"),
            "first_seen_at": normalize_audit_timestamp(r["first_seen_at"]),
            "last_seen_at": normalize_audit_timestamp(r["last_seen_at"]),
        }
        for r in ent_rows
    ]
    edges = [
        {
            "id": r["id"],
            "source": r["src_entity_id"],
            "target": r["dst_entity_id"],
            "relation_type": r["relation_type"],
            "match_strength": r["match_strength"],
            "confidence_rationale": r["confidence_rationale"],
            "explanation": r["explanation"],
            "supporting_providers": json.loads(r["supporting_providers_json"] or "[]"),
            "supporting_observation_ids": json.loads(r["supporting_observation_ids_json"] or "[]"),
            "limitations": r["limitations"],
            "first_observed_at": normalize_audit_timestamp(r["first_observed_at"]),
        }
        for r in rel_rows
    ]
    return {
        "case_id": case_id,
        "nodes": nodes,
        "edges": edges,
        "disclaimer": (
            "Shared hosting, CDN IPs, common names, or matching usernames are investigative "
            "leads only and do NOT prove common ownership or criminal responsibility."
        ),
    }


def get_case_timeline(db: Database, case_id: str) -> list[dict[str, Any]]:
    with db.connection() as conn:
        rows = conn.execute(
            """
            SELECT * FROM timeline_events
            WHERE case_id = ?
            ORDER BY event_time ASC
            """,
            (case_id,),
        ).fetchall()
    return [
        {
            "id": r["id"],
            "case_id": r["case_id"],
            "run_id": r["run_id"],
            "observation_id": r["observation_id"],
            "event_time": normalize_audit_timestamp(r["event_time"]),
            "event_type": r["event_type"],
            "source_name": r["source_name"],
            "summary": r["summary"],
            "confidence": r["confidence"],
            "metadata": json.loads(r["metadata_json"] or "{}"),
        }
        for r in rows
    ]
