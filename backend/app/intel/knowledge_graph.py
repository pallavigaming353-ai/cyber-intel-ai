"""Persistent Intelligence Knowledge Graph (PostgreSQL / SQLite) + STIX 2.1 Export.

Security & Isolation Guarantees:
  - Every `kg_entities` and `kg_relationships` row is scoped by `cyber_cell_id`.
  - Officers and Cell Admins can ONLY query/traverse graph nodes within their own
    `cyber_cell_id`.
  - HQ Admin cannot read Cyber Cell graph nodes unless querying HQ's own
    (`cyber_cell_id IS NULL`) workspace (no silent cross-cell leakage).
  - Every relationship edge is backed by an `originating_evidence_id` FK to
    `normalized_evidence`, supporting sources, timestamps, confidence, and
    contradiction notes.
"""

from __future__ import annotations

import ipaddress
import json
import uuid
from typing import Any, Optional

from app.database import Database, utc_now_iso
from app.intel.correlation import CorrelatedRelationship
from app.intel.schema import NormalizedEvidenceRecord


class KnowledgeGraphService:
    """Manages cell-isolated entities, evidence-backed relationships, traversal, and STIX 2.1 export."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def _upsert_entity(
        self,
        conn: Any,
        *,
        cyber_cell_id: Optional[str],
        case_id: Optional[str],
        entity_type: str,
        canonical_value: str,
        display_value: str,
        confidence_score: float,
        verification_status: str,
        source_tool: str,
        evidence_id: Optional[str],
        opencti_stix_id: Optional[str] = None,
        attributes: Optional[dict[str, Any]] = None,
    ) -> str:
        now = utc_now_iso()
        norm_val = canonical_value.strip().lower()
        norm_type = entity_type.strip().lower()

        if cyber_cell_id is None:
            existing = conn.execute(
                """
                SELECT * FROM kg_entities
                WHERE cyber_cell_id IS NULL AND entity_type = ? AND canonical_value = ?
                LIMIT 1
                """,
                (norm_type, norm_val),
            ).fetchone()
        else:
            existing = conn.execute(
                """
                SELECT * FROM kg_entities
                WHERE cyber_cell_id = ? AND entity_type = ? AND canonical_value = ?
                LIMIT 1
                """,
                (cyber_cell_id, norm_type, norm_val),
            ).fetchone()

        if existing:
            entity_id = existing["entity_id"]
            tools = sorted(set(json.loads(existing["source_tools_json"] or "[]")) | {source_tool})
            ev_ids = list(json.loads(existing["evidence_ids_json"] or "[]"))
            if evidence_id and evidence_id not in ev_ids:
                ev_ids.append(evidence_id)
            merged_attrs = json.loads(existing["attributes_json"] or "{}")
            if attributes:
                merged_attrs.update(attributes)
            new_conf = max(float(existing["confidence_score"]), float(confidence_score))
            new_verif = (
                "disputed"
                if "disputed" in (existing["verification_status"], verification_status)
                else (
                    "verified"
                    if "verified" in (existing["verification_status"], verification_status)
                    else (
                        "corroborated"
                        if "corroborated" in (existing["verification_status"], verification_status)
                        else verification_status
                    )
                )
            )
            stix_id = existing["opencti_stix_id"] or opencti_stix_id
            conn.execute(
                """
                UPDATE kg_entities
                SET last_seen_at = ?, confidence_score = ?, verification_status = ?,
                    source_tools_json = ?, evidence_ids_json = ?, opencti_stix_id = ?,
                    attributes_json = ?
                WHERE entity_id = ?
                """,
                (
                    now,
                    round(new_conf, 3),
                    new_verif,
                    json.dumps(tools),
                    json.dumps(ev_ids[-100:]),
                    stix_id,
                    json.dumps(merged_attrs),
                    entity_id,
                ),
            )
            return entity_id

        entity_id = f"KGE-{uuid.uuid4().hex[:12].upper()}"
        conn.execute(
            """
            INSERT INTO kg_entities (
                entity_id, cyber_cell_id, case_id, entity_type, canonical_value, display_value,
                first_seen_at, last_seen_at, confidence_score, verification_status,
                source_tools_json, evidence_ids_json, opencti_stix_id, attributes_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entity_id,
                cyber_cell_id,
                case_id,
                norm_type,
                norm_val,
                display_value,
                now,
                now,
                round(float(confidence_score), 3),
                verification_status,
                json.dumps([source_tool]),
                json.dumps([evidence_id] if evidence_id else []),
                opencti_stix_id,
                json.dumps(attributes or {}),
            ),
        )
        return entity_id

    def persist_correlated_graph(
        self,
        conn: Any,
        *,
        cyber_cell_id: Optional[str],
        case_id: Optional[str],
        target_type: str,
        target_value: str,
        masked_target: str,
        evidence_items: list[NormalizedEvidenceRecord],
        relationships: list[CorrelatedRelationship],
    ) -> dict[str, Any]:
        """Persist entities and evidence-backed relationships into the cell-scoped KG."""
        root_entity_id = self._upsert_entity(
            conn,
            cyber_cell_id=cyber_cell_id,
            case_id=case_id,
            entity_type=target_type,
            canonical_value=target_value,
            display_value=masked_target,
            confidence_score=0.50,
            verification_status="unverified",
            source_tool="orchestrator:target",
            evidence_id=evidence_items[0].evidence_id if evidence_items else None,
        )

        entity_id_map: dict[tuple[str, str], str] = {
            (target_type.lower(), target_value.strip().lower()): root_entity_id
        }

        for ev in evidence_items:
            stix_id = (ev.metadata or {}).get("opencti_stix_id")
            eid = self._upsert_entity(
                conn,
                cyber_cell_id=cyber_cell_id,
                case_id=case_id,
                entity_type=ev.observed_entity_type,
                canonical_value=ev.observed_entity_value,
                display_value=ev.observed_entity_value,
                confidence_score=ev.confidence_score,
                verification_status=ev.verification_status,
                source_tool=ev.source_tool,
                evidence_id=ev.evidence_id,
                opencti_stix_id=stix_id,
                attributes={"last_classification": ev.classification},
            )
            entity_id_map[(ev.observed_entity_type.lower(), ev.observed_entity_value.strip().lower())] = eid

        persisted_rels: list[dict[str, Any]] = []
        now = utc_now_iso()
        for rel in relationships:
            src_id = entity_id_map.get((rel.source_entity_type.lower(), rel.source_entity_value.lower()))
            tgt_id = entity_id_map.get((rel.target_entity_type.lower(), rel.target_entity_value.lower()))
            if not src_id or not tgt_id:
                continue

            if cyber_cell_id is None:
                existing_rel = conn.execute(
                    """
                    SELECT * FROM kg_relationships
                    WHERE cyber_cell_id IS NULL AND source_entity_id = ?
                      AND target_entity_id = ? AND relationship_type = ?
                    LIMIT 1
                    """,
                    (src_id, tgt_id, rel.relationship_type),
                ).fetchone()
            else:
                existing_rel = conn.execute(
                    """
                    SELECT * FROM kg_relationships
                    WHERE cyber_cell_id = ? AND source_entity_id = ?
                      AND target_entity_id = ? AND relationship_type = ?
                    LIMIT 1
                    """,
                    (cyber_cell_id, src_id, tgt_id, rel.relationship_type),
                ).fetchone()

            if existing_rel:
                rel_id = existing_rel["relationship_id"]
                merged_sources = sorted(
                    set(json.loads(existing_rel["supporting_sources_json"] or "[]"))
                    | set(rel.supporting_sources)
                )
                merged_contrad = sorted(
                    set(json.loads(existing_rel["contradiction_notes_json"] or "[]"))
                    | set(rel.contradiction_notes)
                )
                conn.execute(
                    """
                    UPDATE kg_relationships
                    SET supporting_sources_json = ?, last_observed_at = ?,
                        confidence_score = ?, verification_status = ?,
                        contradiction_notes_json = ?
                    WHERE relationship_id = ?
                    """,
                    (
                        json.dumps(merged_sources),
                        now,
                        round(max(float(existing_rel["confidence_score"]), rel.confidence_score), 3),
                        "disputed" if merged_contrad else rel.verification_status,
                        json.dumps(merged_contrad),
                        rel_id,
                    ),
                )
            else:
                rel_id = f"KGR-{uuid.uuid4().hex[:12].upper()}"
                conn.execute(
                    """
                    INSERT INTO kg_relationships (
                        relationship_id, cyber_cell_id, case_id, source_entity_id, target_entity_id,
                        relationship_type, originating_evidence_id, supporting_sources_json,
                        first_observed_at, last_observed_at, confidence_score,
                        verification_status, contradiction_notes_json, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rel_id,
                        cyber_cell_id,
                        case_id,
                        src_id,
                        tgt_id,
                        rel.relationship_type,
                        rel.originating_evidence_id,
                        json.dumps(rel.supporting_sources),
                        rel.observed_at,
                        now,
                        rel.confidence_score,
                        rel.verification_status,
                        json.dumps(rel.contradiction_notes),
                        json.dumps(rel.metadata),
                    ),
                )

            persisted_rels.append(
                {
                    "relationship_id": rel_id,
                    "source_entity_id": src_id,
                    "target_entity_id": tgt_id,
                    "source_value": rel.source_entity_value,
                    "target_value": rel.target_entity_value,
                    "target_type": rel.target_entity_type,
                    "relationship_type": rel.relationship_type,
                    "originating_evidence_id": rel.originating_evidence_id,
                    "supporting_sources": rel.supporting_sources,
                    "confidence_score": rel.confidence_score,
                    "verification_status": rel.verification_status,
                    "contradiction_notes": rel.contradiction_notes,
                    "metadata": rel.metadata,
                }
            )

        return {
            "root_entity_id": root_entity_id,
            "entities_count": len(entity_id_map),
            "relationships_count": len(persisted_rels),
            "relationships": persisted_rels,
        }

    def query_cell_graph(
        self,
        *,
        cyber_cell_id: Optional[str],
        entity_value: Optional[str] = None,
        entity_type: Optional[str] = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Query entities and relationships strictly within the caller's Cyber Cell boundary."""
        with self.db.connection() as conn:
            where = ["cyber_cell_id IS NULL"] if cyber_cell_id is None else ["cyber_cell_id = ?"]
            params: list[Any] = [] if cyber_cell_id is None else [cyber_cell_id]

            if entity_type:
                where.append("entity_type = ?")
                params.append(entity_type.strip().lower())
            if entity_value:
                where.append("canonical_value LIKE ?")
                params.append(f"%{entity_value.strip().lower()}%")

            params.append(max(1, min(limit, 200)))
            ent_rows = conn.execute(
                f"SELECT * FROM kg_entities WHERE {' AND '.join(where)} ORDER BY last_seen_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()

            entities = [self._serialize_entity(r) for r in ent_rows]
            ent_ids = [e["entity_id"] for e in entities]
            relationships: list[dict[str, Any]] = []

            if ent_ids:
                placeholders = ",".join("?" for _ in ent_ids)
                if cyber_cell_id is None:
                    rel_rows = conn.execute(
                        f"""
                        SELECT * FROM kg_relationships
                        WHERE cyber_cell_id IS NULL
                          AND (source_entity_id IN ({placeholders}) OR target_entity_id IN ({placeholders}))
                        ORDER BY last_observed_at DESC LIMIT 200
                        """,
                        tuple(ent_ids + ent_ids),
                    ).fetchall()
                else:
                    rel_rows = conn.execute(
                        f"""
                        SELECT * FROM kg_relationships
                        WHERE cyber_cell_id = ?
                          AND (source_entity_id IN ({placeholders}) OR target_entity_id IN ({placeholders}))
                        ORDER BY last_observed_at DESC LIMIT 200
                        """,
                        tuple([cyber_cell_id] + ent_ids + ent_ids),
                    ).fetchall()
                relationships = [self._serialize_relationship(r) for r in rel_rows]

        return {
            "cyber_cell_id": cyber_cell_id,
            "entities_count": len(entities),
            "relationships_count": len(relationships),
            "entities": entities,
            "relationships": relationships,
        }

    def export_stix_bundle(
        self,
        *,
        cyber_cell_id: Optional[str],
        entity_value: Optional[str] = None,
    ) -> dict[str, Any]:
        """Export cell-scoped knowledge graph nodes & edges as a STIX 2.1 JSON bundle
        suitable for OpenCTI / MISP synchronization."""
        graph = self.query_cell_graph(cyber_cell_id=cyber_cell_id, entity_value=entity_value, limit=100)
        objects: list[dict[str, Any]] = []
        stix_id_map: dict[str, str] = {}

        def _stix_timestamp(raw_ts: Optional[str]) -> str:
            if not raw_ts:
                return utc_now_iso().replace("+00:00", "Z")
            s = str(raw_ts).strip()
            if s.endswith("+00:00"):
                return s[:-6] + "Z"
            if not s.endswith("Z"):
                return s + "Z"
            return s

        stix_type_map = {
            "domain": "domain-name",
            "subdomain": "domain-name",
            "ip": "ipv4-addr",
            "url": "url",
            "profile_url": "url",
            "email": "email-addr",
            "file_hash": "file",
            "username": "user-account",
        }

        for ent in graph["entities"]:
            val = ent["canonical_value"]
            stix_type = stix_type_map.get(ent["entity_type"], "x-cyber-intel-entity")
            if ent["entity_type"] == "ip":
                try:
                    ip_obj = ipaddress.ip_address(val)
                    stix_type = "ipv6-addr" if ip_obj.version == 6 else "ipv4-addr"
                except ValueError:
                    stix_type = "ipv4-addr"

            sid = ent.get("opencti_stix_id") or f"{stix_type}--{uuid.uuid5(uuid.NAMESPACE_URL, ent['entity_id'])}"
            stix_id_map[ent["entity_id"]] = sid
            obj: dict[str, Any] = {
                "type": stix_type,
                "spec_version": "2.1",
                "id": sid,
                "x_cyber_intel_entity_id": ent["entity_id"],
                "x_cyber_intel_confidence": int(round(ent["confidence_score"] * 100)),
                "x_cyber_intel_verification": ent["verification_status"],
            }
            if stix_type == "file":
                hash_len_map = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
                algo_name = hash_len_map.get(len(val.strip()), "SHA-256")
                obj["hashes"] = {algo_name: val.strip().lower()}
            elif stix_type == "user-account":
                obj["account_login"] = val
            else:
                obj["value"] = val
            objects.append(obj)

        for rel in graph["relationships"]:
            src_sid = stix_id_map.get(rel["source_entity_id"])
            tgt_sid = stix_id_map.get(rel["target_entity_id"])
            if not src_sid or not tgt_sid:
                continue
            created_ts = _stix_timestamp(rel.get("first_observed_at"))
            modified_ts = _stix_timestamp(rel.get("last_observed_at") or rel.get("first_observed_at"))
            objects.append(
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": f"relationship--{uuid.uuid5(uuid.NAMESPACE_URL, rel['relationship_id'])}",
                    "created": created_ts,
                    "modified": modified_ts,
                    "relationship_type": rel["relationship_type"].replace("_", "-"),
                    "source_ref": src_sid,
                    "target_ref": tgt_sid,
                    "confidence": int(round(rel["confidence_score"] * 100)),
                    "x_originating_evidence_id": rel["originating_evidence_id"],
                }
            )

        return {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": objects,
        }

    @staticmethod
    def _serialize_entity(row: Any) -> dict[str, Any]:
        return {
            "entity_id": row["entity_id"],
            "cyber_cell_id": row["cyber_cell_id"],
            "case_id": row["case_id"],
            "entity_type": row["entity_type"],
            "canonical_value": row["canonical_value"],
            "display_value": row["display_value"],
            "first_seen_at": str(row["first_seen_at"]),
            "last_seen_at": str(row["last_seen_at"]),
            "confidence_score": float(row["confidence_score"]),
            "verification_status": row["verification_status"],
            "source_tools": json.loads(row["source_tools_json"] or "[]"),
            "evidence_ids": json.loads(row["evidence_ids_json"] or "[]"),
            "opencti_stix_id": row["opencti_stix_id"],
            "attributes": json.loads(row["attributes_json"] or "{}"),
        }

    @staticmethod
    def _serialize_relationship(row: Any) -> dict[str, Any]:
        return {
            "relationship_id": row["relationship_id"],
            "cyber_cell_id": row["cyber_cell_id"],
            "case_id": row["case_id"],
            "source_entity_id": row["source_entity_id"],
            "target_entity_id": row["target_entity_id"],
            "relationship_type": row["relationship_type"],
            "originating_evidence_id": row["originating_evidence_id"],
            "supporting_sources": json.loads(row["supporting_sources_json"] or "[]"),
            "first_observed_at": str(row["first_observed_at"]),
            "last_observed_at": str(row["last_observed_at"]),
            "confidence_score": float(row["confidence_score"]),
            "verification_status": row["verification_status"],
            "contradiction_notes": json.loads(row["contradiction_notes_json"] or "[]"),
            "metadata": json.loads(row["metadata_json"] or "{}"),
        }
