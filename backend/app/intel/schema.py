"""Common Evidence Schema (21 required provenance, quality & contradiction fields)
and canonical identifier classification/masking for all 8 supported input types:
  - phone
  - email
  - username
  - profile_url
  - domain
  - ip
  - url
  - file_hash (MD5, SHA-1, SHA-256)
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

from app.database import utc_now_iso

SUPPORTED_TARGET_TYPES = frozenset(
    {"phone", "email", "username", "profile_url", "domain", "ip", "url", "file_hash"}
)

VALID_SOURCE_TYPES = frozenset(
    {
        "internal_osint",
        "threat_intel_platform",
        "passive_recon_worker",
        "active_assessment_worker",
        "knowledge_graph",
    }
)

VALID_VERIFICATION_STATUSES = frozenset(
    {"verified", "corroborated", "unverified", "disputed", "false_positive"}
)

VALID_CLASSIFICATIONS = frozenset(
    {
        "verified_fact",
        "corroborated_indicator",
        "unverified_indicator",
        "analytical_hypothesis",
        "false_positive",
        "contradictory_evidence",
    }
)

VALID_FP_RISKS = frozenset({"low", "medium", "high"})

_RE_EMAIL = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_RE_DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,63}$")
_RE_PHONE = re.compile(r"^\+?[0-9][0-9\-\s().]{6,18}[0-9]$")
_RE_MD5 = re.compile(r"^[0-9a-fA-F]{32}$")
_RE_SHA1 = re.compile(r"^[0-9a-fA-F]{40}$")
_RE_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_RE_USERNAME = re.compile(r"^@?[A-Za-z0-9._\-]{2,64}$")

_PROFILE_DOMAINS = (
    "github.com",
    "gitlab.com",
    "x.com",
    "twitter.com",
    "instagram.com",
    "facebook.com",
    "linkedin.com",
    "reddit.com",
    "t.me",
    "youtube.com",
    "medium.com",
    "keybase.io",
)


def compute_raw_reference_hash(payload: Any) -> str:
    """Deterministic SHA-256 hash of raw evidence payload for chain-of-custody integrity."""
    serialized = json.dumps(payload, sort_keys=True, default=str, ensure_ascii=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def detect_hash_algorithm(value: str) -> Optional[str]:
    v = (value or "").strip()
    if _RE_SHA256.match(v):
        return "sha256"
    if _RE_SHA1.match(v):
        return "sha1"
    if _RE_MD5.match(v):
        return "md5"
    return None


def detect_identifier_type(value: str, explicit_type: Optional[str] = None) -> str:
    """Validate or infer one of the 8 supported investigative target types."""
    val = (value or "").strip()
    if not val:
        raise ValueError("Target identifier cannot be empty.")

    if explicit_type:
        et = explicit_type.strip().lower()
        if et not in SUPPORTED_TARGET_TYPES:
            raise ValueError(
                f"Unsupported identifier_type '{et}'. Supported: {sorted(SUPPORTED_TARGET_TYPES)}"
            )
        # Basic sanity checks for explicit types
        if et == "file_hash" and not detect_hash_algorithm(val):
            raise ValueError("Invalid file_hash: expected 32 (MD5), 40 (SHA-1), or 64 (SHA-256) hex chars.")
        if et == "ip":
            try:
                ipaddress.ip_address(val)
            except ValueError as exc:
                raise ValueError(f"Invalid IP address: '{val}'") from exc
        if et == "email" and not _RE_EMAIL.match(val):
            raise ValueError(f"Invalid email address: '{val}'")
        if et in ("url", "profile_url"):
            parsed = urlparse(val)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError(f"Invalid {et}: must start with http:// or https://")
        return et

    # Auto-detection in deterministic specificity order
    if detect_hash_algorithm(val):
        return "file_hash"

    if val.lower().startswith(("http://", "https://")):
        parsed = urlparse(val)
        host = (parsed.hostname or "").lower()
        if any(host == d or host.endswith("." + d) for d in _PROFILE_DOMAINS) and parsed.path.strip("/"):
            return "profile_url"
        return "url"

    try:
        ipaddress.ip_address(val)
        return "ip"
    except ValueError:
        pass

    if _RE_EMAIL.match(val):
        return "email"

    if _RE_PHONE.match(val) and sum(ch.isdigit() for ch in val) >= 7:
        return "phone"

    if _RE_DOMAIN.match(val):
        return "domain"

    if _RE_USERNAME.match(val):
        return "username"

    raise ValueError(
        "Unable to classify target identifier. Specify identifier_type explicitly "
        "(phone, email, username, profile_url, domain, ip, url, file_hash)."
    )


def mask_intel_target(target_type: str, raw_target: str) -> str:
    """Mask sensitive targets for activity logs while keeping forensic traceability via SHA-256."""
    val = (raw_target or "").strip()
    if not val:
        return "***"
    if target_type == "email" and "@" in val:
        local, domain = val.split("@", 1)
        head = local[:2] if len(local) >= 2 else local[:1]
        return f"{head}***@{domain}"
    if target_type == "phone":
        digits = "".join(ch for ch in val if ch.isdigit() or ch == "+")
        if len(digits) >= 6:
            return f"{digits[:3]}******{digits[-4:]}"
        return "***"
    if target_type == "ip":
        if "." in val:
            parts = val.split(".")
            if len(parts) == 4:
                return f"{parts[0]}.{parts[1]}.*.*"
        if ":" in val:
            parts = val.split(":")
            return f"{parts[0]}:{parts[1]}:****"
    if target_type == "file_hash" and len(val) >= 16:
        return f"{val[:8]}...{val[-8:]}"
    if target_type in ("url", "profile_url"):
        parsed = urlparse(val)
        host = parsed.hostname or "***"
        return f"{parsed.scheme}://{host}/***"
    if len(val) <= 4:
        return val[0] + "***"
    return f"{val[:3]}***{val[-3:]}"


def extract_host_from_target(target_type: str, target_value: str) -> Optional[str]:
    """Extract canonical hostname/IP from domain, ip, url, or profile_url."""
    val = (target_value or "").strip()
    if target_type in ("domain", "ip"):
        return val.lower().rstrip(".")
    if target_type in ("url", "profile_url"):
        parsed = urlparse(val)
        return (parsed.hostname or "").lower().rstrip(".") or None
    if target_type == "email" and "@" in val:
        return val.split("@", 1)[1].lower().rstrip(".")
    return None


@dataclass
class NormalizedEvidenceRecord:
    """Common Evidence Schema containing all 21 required fields."""

    # 1-5: Attribution & Scoping
    evidence_id: str
    search_id: str
    case_id: Optional[str]
    cyber_cell_id: Optional[str]
    officer_id: str

    # 6-8: Provenance
    source_tool: str
    source_type: str
    source_url: str

    # 9-13: Target & Observed Entity
    target_identifier: str
    target_type: str
    observed_entity_type: str
    observed_entity_value: str
    finding_summary: str

    # 14-16: Integrity & Timestamps
    raw_reference_hash: str
    collected_at: str = field(default_factory=utc_now_iso)
    event_timestamp: Optional[str] = None

    # 17-21: Quality, Verification, Classification & Contradictions
    confidence_score: float = 0.35
    verification_status: str = "unverified"
    classification: str = "unverified_indicator"
    false_positive_risk: str = "medium"
    contradiction_flags: list[str] = field(default_factory=list)

    # Extra structured attributes (stored in metadata_json, never replaces the 21 core fields)
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.evidence_id:
            self.evidence_id = f"EVID-{uuid.uuid4().hex[:12].upper()}"
        if self.source_type not in VALID_SOURCE_TYPES:
            self.source_type = "internal_osint"
        if self.verification_status not in VALID_VERIFICATION_STATUSES:
            self.verification_status = "unverified"
        if self.classification not in VALID_CLASSIFICATIONS:
            self.classification = "unverified_indicator"
        if self.false_positive_risk not in VALID_FP_RISKS:
            self.false_positive_risk = "medium"
        self.confidence_score = max(0.0, min(1.0, round(float(self.confidence_score), 3)))
        if self.event_timestamp is not None:
            raw_ts = str(self.event_timestamp).strip()
            if not raw_ts:
                self.event_timestamp = None
            elif raw_ts.isdigit():
                self.event_timestamp = datetime.fromtimestamp(int(raw_ts), tz=timezone.utc).replace(microsecond=0).isoformat()
            else:
                try:
                    dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    self.event_timestamp = dt.replace(microsecond=0).isoformat()
                except ValueError:
                    self.event_timestamp = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "search_id": self.search_id,
            "case_id": self.case_id,
            "cyber_cell_id": self.cyber_cell_id,
            "officer_id": self.officer_id,
            "source_tool": self.source_tool,
            "source_type": self.source_type,
            "source_url": self.source_url,
            "target_identifier": self.target_identifier,
            "target_type": self.target_type,
            "observed_entity_type": self.observed_entity_type,
            "observed_entity_value": self.observed_entity_value,
            "finding_summary": self.finding_summary,
            "raw_reference_hash": self.raw_reference_hash,
            "collected_at": self.collected_at,
            "event_timestamp": self.event_timestamp,
            "confidence_score": self.confidence_score,
            "verification_status": self.verification_status,
            "classification": self.classification,
            "false_positive_risk": self.false_positive_risk,
            "contradiction_flags": list(self.contradiction_flags),
            "metadata": dict(self.metadata),
        }


def legacy_confidence_to_score(conf: str, data_status: str) -> float:
    if data_status in ("not_found", "unavailable", "rate_limited", "not_configured"):
        return 0.10
    mapping = {
        "high": 0.85,
        "medium": 0.60,
        "low": 0.35,
        "informational": 0.50,
        "unverified": 0.25,
    }
    return mapping.get((conf or "").lower(), 0.25)


def legacy_classification_to_common(cls: str, data_status: str) -> str:
    if data_status in ("not_found", "unavailable", "rate_limited", "not_configured"):
        return "unverified_indicator"
    mapping = {
        "verified_fact": "verified_fact",
        "indicator": "unverified_indicator",
        "hypothesis": "analytical_hypothesis",
    }
    return mapping.get((cls or "").lower(), "unverified_indicator")


def legacy_finding_to_evidence(
    finding: Any,
    *,
    search_id: str,
    case_id: Optional[str],
    cyber_cell_id: Optional[str],
    officer_id: str,
    target_identifier: str,
    target_type: str,
) -> NormalizedEvidenceRecord:
    """Convert an existing Phase 2 OSINTFinding into a 21-field NormalizedEvidenceRecord."""
    data_status = (
        finding.data_status.value
        if hasattr(finding.data_status, "value")
        else str(finding.data_status)
    )
    raw_data = dict(finding.data or {})
    raw_hash = finding.evidence_sha256 or compute_raw_reference_hash(
        {
            "module": finding.module,
            "source_name": finding.source_name,
            "source_url": finding.source_url,
            "summary": finding.summary,
            "data": raw_data,
        }
    )

    obs_type = target_type
    obs_val = target_identifier
    if finding.category in ("dns", "rdap", "whois", "crtsh") and raw_data.get("domain"):
        obs_type = "domain"
        obs_val = str(raw_data["domain"])
    elif raw_data.get("ip"):
        obs_type = "ip"
        obs_val = str(raw_data["ip"])
    elif raw_data.get("profile_url"):
        obs_type = "profile_url"
        obs_val = str(raw_data["profile_url"])

    fp_warnings = list(getattr(finding, "false_positive_warnings", []) or [])
    fp_risk = "high" if len(fp_warnings) >= 2 else ("medium" if fp_warnings else "low")
    conf_score = legacy_confidence_to_score(finding.confidence, data_status)
    classification = legacy_classification_to_common(
        getattr(finding, "evidence_classification", "indicator"), data_status
    )
    verif = "verified" if classification == "verified_fact" and data_status == "found" else "unverified"

    return NormalizedEvidenceRecord(
        evidence_id=f"EVID-{uuid.uuid4().hex[:12].upper()}",
        search_id=search_id,
        case_id=case_id,
        cyber_cell_id=cyber_cell_id,
        officer_id=officer_id,
        source_tool=f"osint:{finding.module}:{finding.source_name}",
        source_type="internal_osint",
        source_url=finding.source_url,
        target_identifier=target_identifier,
        target_type=target_type,
        observed_entity_type=obs_type,
        observed_entity_value=obs_val,
        finding_summary=finding.summary,
        raw_reference_hash=raw_hash,
        collected_at=finding.collected_at or utc_now_iso(),
        event_timestamp=raw_data.get("registration_date") or raw_data.get("not_before") or None,
        confidence_score=conf_score,
        verification_status=verif,
        classification=classification,
        false_positive_risk=fp_risk,
        contradiction_flags=[],
        metadata={
            "data_status": data_status,
            "category": finding.category,
            "source_reliability": getattr(finding, "source_reliability", "D_unverified_open"),
            "match_reasoning": getattr(finding, "match_reasoning", ""),
            "false_positive_warnings": fp_warnings,
            "raw_data": raw_data,
        },
    )
