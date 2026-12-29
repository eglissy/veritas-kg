"""Pydantic v2 request and response schemas for Veritas-KG REST API."""

from __future__ import annotations

from pydantic import BaseModel, Field


class UserContextRequest(BaseModel):
    """Authenticated principal attributes supplied for pre-retrieval RBAC enforcement."""

    user_id: str = Field(..., min_length=1, examples=["u-auditor"])
    tenant_id: str = Field(default="fincore-eu", min_length=1)
    roles: list[str] = Field(default_factory=lambda: ["internal_auditor"])
    department: str = Field(..., min_length=1, examples=["audit"])
    clearance: str = Field(
        default="INTERNAL",
        description="One of PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED",
    )
    preferred_language: str = Field(default="en", pattern="^(en|sq)$")


class QueryRequest(BaseModel):
    """Hybrid Graph + RAG query request."""

    user: UserContextRequest
    query: str = Field(..., min_length=2, max_length=2000)
    top_k: int = Field(default=5, ge=1, le=15)
    as_of_date: str | None = Field(
        default=None,
        pattern=r"^\d{4}-\d{2}-\d{2}$",
        description="Optional ISO point-in-time cutoff (YYYY-MM-DD).",
    )


class IngestDocumentRequest(BaseModel):
    """Runtime Markdown policy ingestion payload with frontmatter."""

    source_name: str = Field(..., min_length=3, examples=["POL-NEW-007.md"])
    markdown_content: str = Field(..., min_length=20)


class GraphOverviewRequest(BaseModel):
    """Request to fetch the user's RBAC-filtered Knowledge Graph."""

    user: UserContextRequest
    top_centrality: int = Field(default=12, ge=1, le=50)
    as_of_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")


class ImpactAnalysisRequest(BaseModel):
    """Blast-radius impact analysis request for an entity."""

    user: UserContextRequest
    entity_id: str = Field(..., min_length=3, examples=["POLICY::pol_fin_001"])
    max_hops: int = Field(default=2, ge=1, le=4)
    as_of_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")


class ShortestPathRequest(BaseModel):
    """Shortest provenance-backed graph path between two entities."""

    user: UserContextRequest
    source_entity_id: str = Field(..., min_length=3)
    target_entity_id: str = Field(..., min_length=3)
    max_hops: int = Field(default=5, ge=1, le=6)
    as_of_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")


class GraphAnalyticsRequest(BaseModel):
    """Request Brandes betweenness bottlenecks, community clusters, and governance timeline."""

    user: UserContextRequest
    top_k: int = Field(default=8, ge=1, le=30)
    as_of_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")


class DocumentListRequest(BaseModel):
    """List RBAC-authorized documents with full text and version history."""

    user: UserContextRequest


class PolicyDiffRequest(BaseModel):
    """Simulate a proposed policy edit against the active stored version."""

    user: UserContextRequest
    doc_id: str = Field(..., min_length=3, examples=["POL-FIN-001"])
    proposed_markdown: str = Field(..., min_length=20)
    max_hops: int = Field(default=2, ge=1, le=4)


class ComplianceAuditRequest(BaseModel):
    """Run RBAC-scoped FX parity drift, policy override, and control gap checks."""

    user: UserContextRequest
    fx_eur_to_all: float = Field(default=98.5, gt=10.0, lt=500.0)
    fx_tolerance_pct: float = Field(default=1.0, ge=0.0, le=50.0)


class UploadDocumentRequest(BaseModel):
    """Base64-encoded multi-format document upload (.md, .json, .txt, .pdf)."""

    filename: str = Field(..., min_length=3, examples=["POL-ADD-009.pdf"])
    content_base64: str = Field(..., min_length=4)
    metadata_overrides: dict[str, object] | None = None


class AuditExportRequest(BaseModel):
    """Request a cryptographically sealed RBAC-scoped compliance audit bundle or dossier."""

    user: UserContextRequest
    format: str = Field(default="json", pattern="^(json|markdown)$")
    fx_eur_to_all: float = Field(default=98.5, gt=10.0, lt=500.0)
    as_of_date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
