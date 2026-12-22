"""Common provider adapter contract, normalized observation schema, and error classes."""

from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

import httpx

from app.config import Settings


class ProviderCategory(str, Enum):
    DOMAIN = "domain"
    USERNAME = "username"
    EMAIL = "email"
    IP = "ip"
    WEB = "web"
    PHONE = "phone"
    TEST = "test"


class ExecutionStatus(str, Enum):
    OK = "ok"
    NO_DATA = "no_data"
    NOT_CONFIGURED = "not_configured"
    RATE_LIMITED = "rate_limited"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    ERROR = "error"


class ErrorClass(str, Enum):
    NONE = "none"
    NOT_CONFIGURED = "not_configured"
    INVALID_INPUT = "invalid_input"
    RATE_LIMITED = "rate_limited"
    AUTH_ERROR = "auth_error"
    TIMEOUT = "timeout"
    SSRF_BLOCKED = "ssrf_blocked"
    UPSTREAM_ERROR = "upstream_error"
    INVALID_RESPONSE = "invalid_response"
    TOOL_UNAVAILABLE = "tool_unavailable"
    CANCELLED = "cancelled"


def utc_iso_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def sha256_canonical_json(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass
class NormalizedObservation:
    """Single normalized OSINT observation preserving raw/normalized separation and provenance."""

    provider_name: str
    category: str
    source_name: str
    source_url: str
    observation_type: str
    entity_type: str
    entity_value: str
    summary: str
    data_status: str = "found"  # found | not_found | unavailable | rate_limited | not_configured | mock
    source_type: str = "live"  # live | local_library | cli_tool | mock
    raw_payload: dict[str, Any] = field(default_factory=dict)
    normalized: dict[str, Any] = field(default_factory=dict)
    confidence: str = "low"  # high | medium | low | informational
    confidence_rationale: str = ""
    freshness_status: str = "fresh"
    limitations: str = ""
    retrieved_at: str = field(default_factory=utc_iso_now)
    evidence_sha256: str = ""
    event_time: Optional[str] = None  # Optional historical timestamp for timeline (e.g. cert, reg date)

    def finalize_hash(self) -> str:
        if not self.evidence_sha256:
            self.evidence_sha256 = sha256_canonical_json(
                {
                    "provider_name": self.provider_name,
                    "source_name": self.source_name,
                    "source_url": self.source_url,
                    "entity_type": self.entity_type,
                    "entity_value": self.entity_value,
                    "raw_payload": self.raw_payload,
                    "retrieved_at": self.retrieved_at,
                }
            )
        return self.evidence_sha256


@dataclass
class ProviderResult:
    provider_name: str
    category: str
    status: ExecutionStatus
    source_type: str = "live"
    observations: list[NormalizedObservation] = field(default_factory=list)
    error_class: ErrorClass = ErrorClass.NONE
    error_message: Optional[str] = None
    duration_ms: int = 0
    attempt_count: int = 1
    raw_artifacts: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class ProviderHealth:
    provider_name: str
    category: str
    display_name: str
    supported_types: list[str]
    source_type: str
    configured: bool
    available: bool
    requires_api_key: list[str]
    license: str
    status: str  # ready | not_configured | tool_missing
    detail: str = ""
    version: str = ""
    limitations: str = ""
    official_docs: str = ""


class ProviderContext:
    def __init__(
        self,
        *,
        settings: Settings,
        http_client: httpx.Client,
        dns_resolver: Any = None,
        tool_runner: Any = None,
        cancel_event: Any = None,
    ) -> None:
        self.settings = settings
        self.http_client = http_client
        self.dns_resolver = dns_resolver
        self.tool_runner = tool_runner
        self.cancel_event = cancel_event

    def is_cancelled(self) -> bool:
        return bool(self.cancel_event is not None and self.cancel_event.is_set())


class ProviderAdapter(ABC):
    """Unified, independently testable OSINT provider adapter contract."""

    name: str
    display_name: str
    category: ProviderCategory
    supported_types: tuple[str, ...]
    source_type: str = "live"  # live | local_library | cli_tool | mock
    requires_api_key: tuple[str, ...] = ()
    license: str = "Public API"
    official_docs: str = ""
    limitations: str = ""
    timeout_seconds: float = 10.0
    max_retries: int = 1
    enabled_by_default: bool = True

    def is_configured(self, settings: Settings) -> bool:
        return True

    def health(self, settings: Settings, tool_runner: Any = None) -> ProviderHealth:
        configured = self.is_configured(settings)
        return ProviderHealth(
            provider_name=self.name,
            category=self.category.value,
            display_name=self.display_name,
            supported_types=list(self.supported_types),
            source_type=self.source_type,
            configured=configured,
            available=configured,
            requires_api_key=list(self.requires_api_key),
            license=self.license,
            status="ready" if configured else "not_configured",
            detail=(
                "Configured and ready"
                if configured
                else f"Missing server-side credential(s): {', '.join(self.requires_api_key)}"
            ),
            limitations=self.limitations,
            official_docs=self.official_docs,
        )

    @abstractmethod
    def execute(self, identifier_type: str, target: str, ctx: ProviderContext) -> ProviderResult:
        """Run provider lookup and return normalized observations without fabricating data."""
