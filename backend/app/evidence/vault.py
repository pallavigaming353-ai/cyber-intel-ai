"""Content-addressed SHA-256 Evidence Vault with duplicate detection & integrity verification.

Preserves original bytes immutably under `<evidence_vault_dir>/<sha256[:2]>/<sha256>`.
Never silently overwrites or modifies existing evidence artifacts.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Optional

from app.audit import record_audit_event
from app.database import Database, utc_now_iso

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._\-]+")


def _sanitize_filename(name: str) -> str:
    base = Path(name or "artifact.bin").name
    cleaned = _SAFE_NAME_RE.sub("_", base).strip("._")
    return (cleaned or "artifact.bin")[:120]


class EvidenceVault:
    def __init__(self, db: Database, vault_dir: str, max_upload_bytes: int = 5242880) -> None:
        self.db = db
        self.root = Path(vault_dir).resolve()
        self.max_upload_bytes = max_upload_bytes
        self.root.mkdir(parents=True, exist_ok=True)

    def _blob_path(self, sha256_hash: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{64}", sha256_hash):
            raise ValueError("Invalid SHA-256 digest.")
        sub = self.root / sha256_hash[:2]
        target = (sub / sha256_hash).resolve()
        if self.root not in target.parents:
            raise ValueError("Path traversal blocked in Evidence Vault.")
        return target

    def store_artifact(
        self,
        *,
        case_id: str,
        artifact_name: str,
        artifact_type: str,
        content_type: str,
        raw_bytes: bytes,
        source_name: str,
        source_url: str = "",
        acquisition_method: str,
        collected_by_user_id: str,
        collected_by_officer_id: str,
        run_id: Optional[str] = None,
        observation_id: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
        ip_address: Optional[str] = None,
    ) -> dict[str, Any]:
        if len(raw_bytes) > self.max_upload_bytes:
            raise ValueError(
                f"Evidence artifact exceeds max size limit ({self.max_upload_bytes} bytes)."
            )
        if not raw_bytes:
            raise ValueError("Evidence artifact cannot be empty.")

        digest = hashlib.sha256(raw_bytes).hexdigest()
        relpath = f"{digest[:2]}/{digest}"
        blob_path = self._blob_path(digest)
        blob_path.parent.mkdir(parents=True, exist_ok=True)
        if not blob_path.exists():
            blob_path.write_bytes(raw_bytes)
            try:
                os.chmod(blob_path, 0o444)
            except OSError:
                pass

        safe_name = _sanitize_filename(artifact_name)
        now = utc_now_iso()
        extracted_meta = dict(metadata or {})
        extracted_meta.setdefault("original_filename", safe_name)
        extracted_meta.setdefault("sha256", digest)
        extracted_meta.setdefault("byte_size", len(raw_bytes))

        with self.db.connection() as conn:
            dup_row = conn.execute(
                """
                SELECT evidence_id FROM evidence_artifacts
                WHERE case_id = ? AND sha256_hash = ?
                ORDER BY acquired_at ASC LIMIT 1
                """,
                (case_id, digest),
            ).fetchone()
            is_dup = dup_row is not None
            dup_of = str(dup_row["evidence_id"]) if dup_row else None

            evidence_id = self.db.generate_next_evidence_id(conn)
            conn.execute(
                """
                INSERT INTO evidence_artifacts (
                    evidence_id, case_id, run_id, observation_id,
                    artifact_name, artifact_type, content_type, byte_size,
                    sha256_hash, storage_relpath, source_name, source_url,
                    acquisition_method, collected_by_user_id, collected_by_officer_id,
                    is_duplicate, duplicate_of_evidence_id, metadata_json, acquired_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    case_id,
                    run_id,
                    observation_id,
                    safe_name,
                    artifact_type,
                    content_type,
                    len(raw_bytes),
                    digest,
                    relpath,
                    source_name,
                    source_url,
                    acquisition_method,
                    collected_by_user_id,
                    collected_by_officer_id,
                    self.db.bool_val(is_dup),
                    dup_of,
                    json.dumps(extracted_meta, sort_keys=True, default=str),
                    now,
                ),
            )
            record_audit_event(
                conn,
                action="evidence.stored",
                actor_user_id=collected_by_user_id,
                actor_officer_id=collected_by_officer_id,
                severity="info",
                target_type="evidence",
                target_id=evidence_id,
                ip_address=ip_address,
                details={
                    "case_id": case_id,
                    "sha256": digest,
                    "byte_size": len(raw_bytes),
                    "is_duplicate": is_dup,
                    "artifact_type": artifact_type,
                },
            )
            row = conn.execute(
                "SELECT * FROM evidence_artifacts WHERE evidence_id = ?", (evidence_id,)
            ).fetchone()
            return self._row_to_dict(row)

    def read_and_verify(self, case_id: str, evidence_id: str) -> tuple[dict[str, Any], bytes, bool]:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM evidence_artifacts WHERE case_id = ? AND evidence_id = ?",
                (case_id, evidence_id),
            ).fetchone()
        if not row:
            raise FileNotFoundError(f"Evidence artifact '{evidence_id}' not found in case '{case_id}'.")
        meta = self._row_to_dict(row)
        blob_path = self._blob_path(meta["sha256_hash"])
        if not blob_path.is_file():
            return meta, b"", False
        content = blob_path.read_bytes()
        actual_hash = hashlib.sha256(content).hexdigest()
        return meta, content, (actual_hash == meta["sha256_hash"])

    def list_for_case(self, case_id: str) -> list[dict[str, Any]]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_artifacts WHERE case_id = ? ORDER BY acquired_at DESC",
                (case_id,),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        from app.audit import normalize_audit_timestamp

        return {
            "evidence_id": row["evidence_id"],
            "case_id": row["case_id"],
            "run_id": row["run_id"],
            "observation_id": row["observation_id"],
            "artifact_name": row["artifact_name"],
            "artifact_type": row["artifact_type"],
            "content_type": row["content_type"],
            "byte_size": int(row["byte_size"]),
            "sha256_hash": row["sha256_hash"],
            "source_name": row["source_name"],
            "source_url": row["source_url"],
            "acquisition_method": row["acquisition_method"],
            "collected_by_officer_id": row["collected_by_officer_id"],
            "is_duplicate": bool(row["is_duplicate"]),
            "duplicate_of_evidence_id": row["duplicate_of_evidence_id"],
            "metadata": json.loads(row["metadata_json"] or "{}"),
            "acquired_at": normalize_audit_timestamp(row["acquired_at"]),
        }
