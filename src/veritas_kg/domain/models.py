"""Core typed domain models and enterprise knowledge ontology for Veritas-KG."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any


class ClearanceLevel(IntEnum):
    """Hierarchical enterprise data classification levels."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3

    @classmethod
    def from_str(cls, value: str) -> ClearanceLevel:
        normalized = value.strip().upper()
        try:
            return cls[normalized]
        except KeyError as exc:
            valid = ", ".join(level.name for level in cls)
            raise ValueError(f"Invalid clearance level '{value}'. Expected one of: {valid}") from exc


class EntityType(str, Enum):
    """Typed ontology nodes for enterprise policy, compliance, and financial auditing."""

    POLICY = "POLICY"
    ROLE = "ROLE"
    DEPARTMENT = "DEPARTMENT"
    THRESHOLD = "THRESHOLD"
    CONTROL = "CONTROL"
    SYSTEM = "SYSTEM"
    REGULATION = "REGULATION"
    RISK = "RISK"
    COMMITTEE = "COMMITTEE"


class RelationType(str, Enum):
    """Typed directed ontology edges connecting enterprise entities."""

    REQUIRES = "REQUIRES"
    APPROVES = "APPROVES"
    GOVERNS = "GOVERNS"
    MITIGATES = "MITIGATES"
    ESCALATES_TO = "ESCALATES_TO"
    REFERENCES = "REFERENCES"
    SUPERSEDES = "SUPERSEDES"
    APPLIES_TO = "APPLIES_TO"
    ENFORCED_BY = "ENFORCED_BY"
    CONFLICTS_WITH = "CONFLICTS_WITH"


@dataclass(frozen=True)
class AccessPolicy:
    """Resource-level access control policy attached to documents and chunks."""

    tenant_id: str
    clearance: ClearanceLevel
    allowed_departments: frozenset[str] = field(default_factory=frozenset)
    allowed_roles: frozenset[str] = field(default_factory=frozenset)
    denied_roles: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not self.tenant_id or not self.tenant_id.strip():
            raise ValueError("AccessPolicy.tenant_id must be non-empty.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "clearance": self.clearance.name,
            "allowed_departments": sorted(self.allowed_departments),
            "allowed_roles": sorted(self.allowed_roles),
            "denied_roles": sorted(self.denied_roles),
        }


@dataclass(frozen=True)
class UserContext:
    """Authenticated principal context used for pre-retrieval RBAC enforcement."""

    user_id: str
    tenant_id: str
    roles: frozenset[str]
    department: str
    clearance: ClearanceLevel
    preferred_language: str = "en"

    def __post_init__(self) -> None:
        if not self.user_id.strip():
            raise ValueError("UserContext.user_id must be non-empty.")
        if not self.tenant_id.strip():
            raise ValueError("UserContext.tenant_id must be non-empty.")
        if not self.department.strip():
            raise ValueError("UserContext.department must be non-empty.")


@dataclass(frozen=True)
class AccessDecision:
    """Auditable outcome of a single RBAC policy evaluation."""

    allowed: bool
    reason: str
    resource_id: str
    user_id: str


@dataclass(frozen=True)
class Document:
    """Canonical ingested enterprise document with provenance and access policy."""

    doc_id: str
    title: str
    source_path: str
    language: str
    version: str
    effective_date: str
    owner_department: str
    content_hash: str
    access_policy: AccessPolicy
    raw_text: str
    tags: tuple[str, ...] = ()
    ingested_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )


@dataclass(frozen=True)
class Chunk:
    """Section-aware retrievable unit with exact structural provenance."""

    chunk_id: str
    doc_id: str
    chunk_index: int
    section_path: str
    clause_id: str | None
    language: str
    text: str
    word_count: int
    content_hash: str
    access_policy: AccessPolicy
    char_start: int
    char_end: int


@dataclass(frozen=True)
class Entity:
    """Canonical node in the enterprise Knowledge Graph."""

    entity_id: str
    canonical_name: str
    entity_type: EntityType
    aliases: tuple[str, ...] = ()
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Relation:
    """Directed provenance-backed edge in the enterprise Knowledge Graph."""

    relation_id: str
    source_entity_id: str
    target_entity_id: str
    relation_type: RelationType
    evidence_chunk_id: str
    doc_id: str
    confidence: float = 1.0
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class IngestionResult:
    """Output bundle produced by ingesting a document into structured chunks."""

    document: Document
    chunks: tuple[Chunk, ...]
