"""Versioned FastAPI application exposing Veritas-KG RAG, Graph, Audit, Evals, and Web UI."""

from __future__ import annotations

import atexit
import base64
import binascii
import json
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse

from veritas_kg import __version__
from veritas_kg.api.schemas import (
    AuditExportRequest,
    ComplianceAuditRequest,
    DocumentListRequest,
    GraphAnalyticsRequest,
    GraphOverviewRequest,
    ImpactAnalysisRequest,
    IngestDocumentRequest,
    PolicyDiffRequest,
    QueryRequest,
    ShortestPathRequest,
    UploadDocumentRequest,
    UserContextRequest,
)
from veritas_kg.config import PROJECT_ROOT, Settings
from veritas_kg.domain.models import UserContext
from veritas_kg.engine import VeritasEngine
from veritas_kg.evals.dataset import EVAL_PERSONAS
from veritas_kg.evals.runner import EvalRunner, save_eval_reports
from veritas_kg.ingestion.parser import DocumentParseError
from veritas_kg.security.rbac import build_user_context

WEB_INDEX_PATH = Path(__file__).resolve().parents[1] / "web" / "index.html"


def _to_user_context(payload: UserContextRequest) -> UserContext:
    try:
        return build_user_context(
            user_id=payload.user_id,
            tenant_id=payload.tenant_id,
            roles=payload.roles,
            department=payload.department,
            clearance=payload.clearance,
            preferred_language=payload.preferred_language,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def create_app(
    *,
    db_path: Path | str | None = None,
    corpus_dir: Path | None = None,
    reports_dir: Path | None = None,
) -> FastAPI:
    """Create and configure a FastAPI instance backed by VeritasEngine."""
    settings = Settings.from_env()
    resolved_db = db_path if db_path is not None else settings.db_path
    resolved_corpus = corpus_dir if corpus_dir is not None else settings.corpus_dir
    resolved_reports = reports_dir if reports_dir is not None else PROJECT_ROOT / "reports"

    state: dict[str, VeritasEngine | None] = {"engine": None}

    def get_engine() -> VeritasEngine:
        eng = state["engine"]
        if eng is None:
            eng = VeritasEngine(resolved_db)
            if resolved_corpus.exists() and resolved_corpus.is_dir():
                eng.ingest_directory(resolved_corpus)
            state["engine"] = eng
            atexit.register(eng.close)
        return eng

    def close_engine() -> None:
        eng = state["engine"]
        if eng is not None:
            eng.close()
            state["engine"] = None

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        get_engine()
        try:
            yield
        finally:
            close_engine()

    application = FastAPI(
        title="Veritas-KG API",
        version=__version__,
        description=(
            "Enterprise Knowledge Graph & Hybrid RAG Platform with Pre-Retrieval RBAC, "
            "Citation Verification, Policy Conflict Alerts, and Tamper-Evident Audit Logging."
        ),
        lifespan=lifespan,
    )
    application.state.get_engine = get_engine
    application.state.close_engine = close_engine
    application.state.reports_dir = resolved_reports

    @application.get("/", response_class=HTMLResponse, include_in_schema=False)
    def serve_dashboard() -> HTMLResponse:
        if not WEB_INDEX_PATH.exists():
            return HTMLResponse("<h1>Veritas-KG UI not found</h1>", status_code=404)
        return HTMLResponse(WEB_INDEX_PATH.read_text(encoding="utf-8"))

    @application.get("/health")
    def health_check() -> dict[str, Any]:
        engine = get_engine()
        chain_valid, chain_msg = engine.verify_audit_integrity()
        return {
            "status": "ok" if chain_valid else "degraded",
            "service": "veritas-kg",
            "version": __version__,
            "audit_chain_valid": chain_valid,
            "audit_chain_message": chain_msg,
            "stats": engine.store.get_stats(),
        }

    @application.get("/api/v1/personas")
    def list_personas() -> dict[str, Any]:
        """List built-in enterprise personas with their live RBAC-authorized document visibility."""
        engine = get_engine()
        items: list[dict[str, Any]] = []
        for key, user in EVAL_PERSONAS.items():
            auth_docs = engine.store.get_authorized_documents(user, engine.rbac)
            auth_entities = engine.store.get_authorized_entities(user, engine.rbac)
            items.append(
                {
                    "key": key,
                    "user_id": user.user_id,
                    "tenant_id": user.tenant_id,
                    "department": user.department,
                    "clearance": user.clearance.name,
                    "roles": sorted(user.roles),
                    "authorized_doc_ids": [d.doc_id for d in auth_docs],
                    "authorized_doc_count": len(auth_docs),
                    "authorized_entity_count": len(auth_entities),
                }
            )
        return {"personas": items}

    @application.post("/api/v1/query")
    def query_rag(request: QueryRequest) -> dict[str, Any]:
        """Run pre-retrieval RBAC & temporal Hybrid Search + Grounded RAG + Citation Verification."""
        engine = get_engine()
        user = _to_user_context(request.user)
        resp = engine.ask(
            user,
            request.query,
            top_k=request.top_k,
            as_of_date=request.as_of_date,
        )

        return {
            "query": resp.query,
            "language": resp.language,
            "answer": resp.answer,
            "abstained": resp.abstained,
            "abstain_reason": resp.abstain_reason,
            "audit_event_id": resp.audit_event_id,
            "provider_name": resp.provider_name,
            "latency_ms": resp.latency_ms,
            "authorized_doc_count": resp.retrieval.authorized_doc_count,
            "citations": [asdict(c) for c in resp.citations],
            "policy_alerts": [asdict(a) for a in resp.policy_alerts],
            "verification": {
                "passed": resp.verification.passed,
                "groundedness_score": resp.verification.groundedness_score,
                "cited_chunk_ids": list(resp.verification.cited_chunk_ids),
                "invalid_citations": list(resp.verification.invalid_citations),
                "unverified_numbers": list(resp.verification.unverified_numbers),
                "unverified_policy_codes": list(resp.verification.unverified_policy_codes),
                "failure_reasons": list(resp.verification.failure_reasons),
            },
            "retrieval": {
                "expanded_query": resp.retrieval.expanded_query,
                "latency_ms": resp.retrieval.latency_ms,
                "seed_entities": [
                    {
                        "entity_id": e.entity_id,
                        "canonical_name": e.canonical_name,
                        "entity_type": e.entity_type.value,
                    }
                    for e in resp.retrieval.seed_entities
                ],
                "traversed_relation_count": len(resp.retrieval.traversed_relations),
                "hits": [
                    {
                        "chunk_id": h.chunk.chunk_id,
                        "doc_id": h.chunk.doc_id,
                        "clause_id": h.chunk.clause_id,
                        "section_path": h.chunk.section_path,
                        "language": h.chunk.language,
                        "text": h.chunk.text,
                        "rrf_score": h.rrf_score,
                        "bm25_rank": h.bm25_rank,
                        "bm25_score": h.bm25_score,
                        "dense_rank": h.dense_rank,
                        "dense_score": h.dense_score,
                        "graph_rank": h.graph_rank,
                        "graph_score": h.graph_score,
                        "channels": list(h.channels),
                        "matched_entities": list(h.matched_entities),
                    }
                    for h in resp.retrieval.hits
                ],
            },
        }

    @application.post("/api/v1/ingest")
    def ingest_document(request: IngestDocumentRequest) -> dict[str, Any]:
        """Atomically ingest or update a Markdown policy document into SQLite + FTS5 + KG."""
        engine = get_engine()
        try:
            status = engine.ingest_text(
                request.markdown_content,
                source_path=request.source_name,
            )
        except (DocumentParseError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "status": status,
            "source_name": request.source_name,
            "stats": engine.store.get_stats(),
        }

    @application.post("/api/v1/graph/overview")
    def graph_overview(request: GraphOverviewRequest) -> dict[str, Any]:
        """Return RBAC-filtered (and optional point-in-time) Knowledge Graph nodes, edges, and PageRank."""
        engine = get_engine()
        user = _to_user_context(request.user)
        auth_docs = engine.store.get_authorized_documents(
            user, engine.rbac, as_of_date=request.as_of_date
        )
        entities = engine.store.get_authorized_entities(
            user, engine.rbac, as_of_date=request.as_of_date
        )
        relations = engine.store.get_authorized_relations(
            user, engine.rbac, as_of_date=request.as_of_date
        )
        centrality = engine.graph.compute_centrality(
            user, top_k=max(len(entities), 1), as_of_date=request.as_of_date
        )
        centrality_map = {c.entity.entity_id: (c.degree, c.pagerank) for c in centrality}

        return {
            "user_id": user.user_id,
            "clearance": user.clearance.name,
            "as_of_date": request.as_of_date,
            "authorized_doc_ids": [d.doc_id for d in auth_docs],
            "node_count": len(entities),
            "edge_count": len(relations),
            "nodes": [
                {
                    "entity_id": ent.entity_id,
                    "canonical_name": ent.canonical_name,
                    "entity_type": ent.entity_type.value,
                    "degree": centrality_map.get(ent.entity_id, (0, 0.0))[0],
                    "pagerank": centrality_map.get(ent.entity_id, (0, 0.0))[1],
                }
                for ent in entities.values()
            ],
            "edges": [
                {
                    "relation_id": rel.relation_id,
                    "source": rel.source_entity_id,
                    "target": rel.target_entity_id,
                    "relation_type": rel.relation_type.value,
                    "evidence_chunk_id": rel.evidence_chunk_id,
                    "doc_id": rel.doc_id,
                }
                for rel in relations
            ],
            "top_centrality": [
                {
                    "entity_id": c.entity.entity_id,
                    "canonical_name": c.entity.canonical_name,
                    "entity_type": c.entity.entity_type.value,
                    "degree": c.degree,
                    "pagerank": c.pagerank,
                }
                for c in centrality[: request.top_centrality]
            ],
        }

    @application.post("/api/v1/graph/impact")
    def graph_impact(request: ImpactAnalysisRequest) -> dict[str, Any]:
        """Compute RBAC-filtered blast radius for changing a policy, role, or control."""
        engine = get_engine()
        user = _to_user_context(request.user)
        report = engine.graph.analyze_impact(
            user,
            request.entity_id,
            max_hops=request.max_hops,
            as_of_date=request.as_of_date,
        )
        if report is None:
            raise HTTPException(
                status_code=404,
                detail=f"Entity '{request.entity_id}' not found in authorized Knowledge Graph.",
            )
        return {
            "root_entity": {
                "entity_id": report.root_entity.entity_id,
                "canonical_name": report.root_entity.canonical_name,
                "entity_type": report.root_entity.entity_type.value,
            },
            "max_hops": report.max_hops,
            "impacted_entity_count": len(report.impacted_entities),
            "impacted_policy_ids": list(report.impacted_policy_ids),
            "affected_doc_ids": list(report.affected_doc_ids),
            "affected_chunk_ids": list(report.affected_chunk_ids),
            "impacted_entities": [
                {
                    "entity_id": e.entity_id,
                    "canonical_name": e.canonical_name,
                    "entity_type": e.entity_type.value,
                }
                for e in report.impacted_entities
            ],
        }

    @application.post("/api/v1/graph/path")
    def graph_shortest_path(request: ShortestPathRequest) -> dict[str, Any]:
        """Find shortest authorized provenance-backed explanation path between two entities."""
        engine = get_engine()
        user = _to_user_context(request.user)
        path = engine.graph.find_shortest_path(
            user,
            request.source_entity_id,
            request.target_entity_id,
            max_hops=request.max_hops,
            as_of_date=request.as_of_date,
        )
        if path is None:
            return {
                "found": False,
                "source_entity_id": request.source_entity_id,
                "target_entity_id": request.target_entity_id,
                "hops": [],
            }
        return {
            "found": True,
            "length": path.length,
            "source_entity_id": path.source_entity_id,
            "target_entity_id": path.target_entity_id,
            "hops": [asdict(h) for h in path.hops],
        }

    @application.get("/api/v1/audit")
    def get_audit_trail(
        limit: int = Query(default=30, ge=1, le=200),
        user_id: str | None = Query(default=None),
    ) -> dict[str, Any]:
        """Return recent compliance audit logs plus live SHA-256 hash-chain verification."""
        engine = get_engine()
        chain_valid, chain_msg = engine.verify_audit_integrity()
        entries = engine.get_audit_logs(limit=limit, user_id=user_id)
        return {
            "chain_valid": chain_valid,
            "chain_message": chain_msg,
            "count": len(entries),
            "entries": [asdict(e) for e in entries],
        }

    @application.get("/api/v1/evals/latest")
    def get_latest_evals(refresh: bool = Query(default=False)) -> dict[str, Any]:
        """Return latest 32-case bilingual RAG & Adversarial RBAC benchmark report."""
        json_path = resolved_reports / "eval_latest.json"
        if json_path.exists() and not refresh:
            return json.loads(json_path.read_text(encoding="utf-8"))

        with VeritasEngine(":memory:") as eval_engine:
            if resolved_corpus.exists():
                eval_engine.ingest_directory(resolved_corpus)
            report = EvalRunner(eval_engine, top_k=5).run()
            try:
                save_eval_reports(report, resolved_reports)
            except OSError:
                pass
            return report.to_dict()

    @application.post("/api/v1/documents")
    def list_authorized_documents(request: DocumentListRequest) -> dict[str, Any]:
        """Return RBAC-authorized documents with metadata, raw text, and version counts."""
        engine = get_engine()
        user = _to_user_context(request.user)
        docs = engine.store.get_authorized_documents(user, engine.rbac)
        items: list[dict[str, Any]] = []
        for d in docs:
            versions = engine.store.get_document_versions(user, engine.rbac, d.doc_id)
            frontmatter_lines = [
                "---",
                f"doc_id: {d.doc_id}",
                f"title: {d.title}",
                f"language: {d.language}",
                f"version: {d.version}",
                f"effective_date: {d.effective_date}",
                f"owner_department: {d.owner_department}",
                f"tenant_id: {d.access_policy.tenant_id}",
                f"clearance: {d.access_policy.clearance.name}",
                f"allowed_departments: [{', '.join(sorted(d.access_policy.allowed_departments))}]",
                f"allowed_roles: [{', '.join(sorted(d.access_policy.allowed_roles))}]",
            ]
            if d.access_policy.denied_roles:
                frontmatter_lines.append(
                    f"denied_roles: [{', '.join(sorted(d.access_policy.denied_roles))}]"
                )
            frontmatter_lines.append("---")
            full_markdown = "\n".join(frontmatter_lines) + "\n\n" + d.raw_text

            items.append(
                {
                    "doc_id": d.doc_id,
                    "title": d.title,
                    "language": d.language,
                    "version": d.version,
                    "effective_date": d.effective_date,
                    "owner_department": d.owner_department,
                    "clearance": d.access_policy.clearance.name,
                    "allowed_departments": sorted(d.access_policy.allowed_departments),
                    "allowed_roles": sorted(d.access_policy.allowed_roles),
                    "denied_roles": sorted(d.access_policy.denied_roles),
                    "content_hash": d.content_hash,
                    "version_count": len(versions),
                    "raw_text": d.raw_text,
                    "full_markdown": full_markdown,
                }
            )
        return {"count": len(items), "documents": items}

    @application.post("/api/v1/documents/diff")
    def simulate_policy_diff(request: PolicyDiffRequest) -> dict[str, Any]:
        """Simulate clause-level diff, quantitative threshold shift, and KG blast radius."""
        engine = get_engine()
        user = _to_user_context(request.user)
        try:
            sim = engine.simulate_policy_change(
                user,
                request.doc_id,
                request.proposed_markdown,
                max_hops=request.max_hops,
            )
        except (DocumentParseError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if sim is None:
            raise HTTPException(
                status_code=404,
                detail=f"Document '{request.doc_id}' is not accessible under the active RBAC scope.",
            )
        return asdict(sim)

    @application.post("/api/v1/compliance/audit")
    def compliance_conflict_audit(request: ComplianceAuditRequest) -> dict[str, Any]:
        """Run RBAC-scoped FX parity drift (ALL/EUR), override, and control gap analysis."""
        engine = get_engine()
        user = _to_user_context(request.user)
        report = engine.run_compliance_audit(
            user,
            fx_eur_to_all=request.fx_eur_to_all,
            fx_tolerance_pct=request.fx_tolerance_pct,
        )
        return asdict(report)

    @application.post("/api/v1/query/plan")
    def query_multihop_plan(request: QueryRequest) -> dict[str, Any]:
        """Decompose compound queries, compute KG entity bridge paths, and rerank via MMR."""
        engine = get_engine()
        user = _to_user_context(request.user)
        plan = engine.plan_multihop_query(
            user,
            request.query,
            top_k=request.top_k,
            as_of_date=request.as_of_date,
        )
        return {
            "original_query": plan.original_query,
            "decomposed": plan.decomposed,
            "mmr_lambda": plan.mmr_lambda,
            "sub_queries": [asdict(sq) for sq in plan.sub_queries],
            "bridge_paths": [
                {
                    "source_entity_id": p.source_entity_id,
                    "target_entity_id": p.target_entity_id,
                    "length": p.length,
                    "hops": [asdict(h) for h in p.hops],
                }
                for p in plan.bridge_paths
            ],
            "reranked_hits": [
                {
                    "chunk_id": h.chunk.chunk_id,
                    "doc_id": h.chunk.doc_id,
                    "clause_id": h.chunk.clause_id,
                    "section_path": h.chunk.section_path,
                    "rrf_score": h.rrf_score,
                    "channels": list(h.channels),
                }
                for h in plan.reranked_hits
            ],
        }

    @application.post("/api/v1/graph/analytics")
    def graph_analytics(request: GraphAnalyticsRequest) -> dict[str, Any]:
        """Compute Brandes betweenness bottlenecks, clusters, and temporal governance timeline."""
        engine = get_engine()
        user = _to_user_context(request.user)
        topology = engine.compute_graph_topology(
            user,
            top_k=request.top_k,
            as_of_date=request.as_of_date,
        )
        timeline = engine.compute_governance_timeline(user)
        return {
            "topology": asdict(topology),
            "timeline": [asdict(s) for s in timeline],
        }

    @application.post("/api/v1/ingest/upload")
    def upload_document(request: UploadDocumentRequest) -> dict[str, Any]:
        """Ingest a base64-encoded `.md`, `.json`, `.txt`, or `.pdf` policy document."""
        engine = get_engine()
        try:
            raw_bytes = base64.b64decode(request.content_base64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid base64 payload: {exc}") from exc

        try:
            status = engine.ingest_bytes(
                filename=request.filename,
                raw_bytes=raw_bytes,
                metadata_overrides=request.metadata_overrides,
            )
        except (DocumentParseError, ValueError, UnicodeDecodeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {
            "status": status,
            "filename": request.filename,
            "stats": engine.store.get_stats(),
        }

    @application.post("/api/v1/audit/export")
    def export_audit_bundle(request: AuditExportRequest) -> Any:
        """Export an RBAC-scoped, SHA-256-sealed compliance audit bundle (JSON or Markdown)."""
        engine = get_engine()
        user = _to_user_context(request.user)
        bundle = engine.export_audit_bundle(
            user,
            fx_eur_to_all=request.fx_eur_to_all,
            as_of_date=request.as_of_date,
        )
        if request.format == "markdown":
            md = engine.exporter.render_markdown_dossier(bundle)
            return PlainTextResponse(
                content=md,
                media_type="text/markdown; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="veritas_audit_{user.user_id}.md"'
                },
            )
        return bundle

    return application


app = create_app()
