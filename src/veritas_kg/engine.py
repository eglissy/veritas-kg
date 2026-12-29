"""Unified top-level Veritas-KG Enterprise Knowledge Graph & Hybrid RAG Engine."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from veritas_kg.audit.exporter import AuditBundleExporter
from veritas_kg.audit.logger import AuditEntry, ComplianceAuditLogger
from veritas_kg.domain.models import UserContext
from veritas_kg.graph.analytics import (
    GraphAnalyticsEngine,
    GraphTopologyReport,
    TimelineSnapshot,
)
from veritas_kg.graph.conflicts import ComplianceAuditReport, ComplianceConflictAuditor
from veritas_kg.graph.engine import KnowledgeGraphService
from veritas_kg.graph.extractor import KnowledgeExtractor
from veritas_kg.ingestion.diff import PolicyChangeSimulation, PolicyDiffEngine
from veritas_kg.ingestion.loaders import MultiFormatDocumentLoader
from veritas_kg.ingestion.parser import DocumentIngestionPipeline
from veritas_kg.rag.synthesizer import (
    AnswerSynthesizer,
    Citation,
    DeterministicGroundedSynthesizer,
    PolicyAlert,
    detect_language,
    detect_policy_alerts,
)
from veritas_kg.rag.verifier import ClaimVerifier, VerificationReport
from veritas_kg.retrieval.hybrid import (
    HybridRetrievalConfig,
    HybridRetriever,
    RetrievalResult,
)
from veritas_kg.retrieval.planner import MultiHopQueryPlanner, QueryPlanResult
from veritas_kg.security.rbac import RBACPolicyEngine


@dataclass(frozen=True)
class RAGResponse:
    """Complete, auditable enterprise RAG response returned by VeritasEngine.ask()."""

    query: str
    language: str
    answer: str
    abstained: bool
    abstain_reason: str | None
    citations: tuple[Citation, ...]
    policy_alerts: tuple[PolicyAlert, ...]
    verification: VerificationReport
    retrieval: RetrievalResult
    audit_event_id: str
    provider_name: str
    latency_ms: float


class VeritasEngine:
    """End-to-end production facade uniting Ingestion, KG, RBAC Hybrid Retrieval, RAG & Audit."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        pipeline: DocumentIngestionPipeline | None = None,
        extractor: KnowledgeExtractor | None = None,
        rbac: RBACPolicyEngine | None = None,
        retrieval_config: HybridRetrievalConfig | None = None,
        synthesizer: AnswerSynthesizer | None = None,
        verifier: ClaimVerifier | None = None,
        fail_closed_on_unverified: bool = True,
    ) -> None:
        self.kg_service = KnowledgeGraphService(
            db_path,
            pipeline=pipeline,
            extractor=extractor,
            rbac=rbac,
        )
        self.store = self.kg_service.store
        self.rbac = self.kg_service.rbac
        self.graph = self.kg_service.graph
        self.retriever = HybridRetriever(
            self.store,
            self.graph,
            self.rbac,
            config=retrieval_config,
        )
        self.planner = MultiHopQueryPlanner(self.retriever, self.graph)
        self.diff_engine = PolicyDiffEngine(
            self.store,
            self.graph,
            self.rbac,
            pipeline=self.kg_service.pipeline,
        )
        self.conflict_auditor = ComplianceConflictAuditor(self.store, self.graph, self.rbac)
        self.analytics = GraphAnalyticsEngine(self.store, self.rbac)
        self.loader = MultiFormatDocumentLoader()
        self.exporter = AuditBundleExporter()
        self.synthesizer: AnswerSynthesizer = synthesizer or DeterministicGroundedSynthesizer()
        self.verifier = verifier or ClaimVerifier()
        self.audit = ComplianceAuditLogger(self.store)
        self.fail_closed_on_unverified = fail_closed_on_unverified

    def close(self) -> None:
        self.kg_service.close()

    def __enter__(self) -> VeritasEngine:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def ingest_directory(self, directory: Path) -> dict[str, str]:
        statuses = self.kg_service.ingest_directory(directory)
        self.retriever.clear_cache()
        return statuses

    def ingest_file(self, path: Path) -> str:
        status = self.kg_service.ingest_file(path)
        self.retriever.clear_cache()
        return status

    def ingest_text(self, raw_content: str, *, source_path: str) -> str:
        status = self.kg_service.ingest_text(raw_content, source_path=source_path)
        self.retriever.clear_cache()
        return status

    def ingest_bytes(
        self,
        *,
        filename: str,
        raw_bytes: bytes,
        metadata_overrides: dict[str, object] | None = None,
    ) -> str:
        """Ingest `.md`, `.json`, `.txt`, or `.pdf` bytes into SQLite + FTS5 + KG."""
        canonical_md = self.loader.to_canonical_markdown(
            filename=filename,
            raw_bytes=raw_bytes,
            metadata_overrides=metadata_overrides,
        )
        return self.ingest_text(canonical_md, source_path=filename)

    def ask(
        self,
        user: UserContext,
        query: str,
        *,
        top_k: int | None = None,
        as_of_date: str | None = None,
    ) -> RAGResponse:
        """Execute pre-retrieval RBAC & temporal hybrid search, grounded synthesis, verification, and audit."""
        t0 = time.perf_counter()
        language = detect_language(query, fallback=user.preferred_language)

        retrieval = self.retriever.retrieve(user, query, top_k=top_k, as_of_date=as_of_date)
        policy_alerts = detect_policy_alerts(retrieval)

        draft = self.synthesizer.synthesize(
            query=query,
            language=language,
            retrieval=retrieval,
            policy_alerts=policy_alerts,
        )

        auth_chunks_map = {hit.chunk.chunk_id: hit.chunk for hit in retrieval.hits}
        verification = self.verifier.verify(
            draft.answer_text,
            auth_chunks_map,
            abstained=draft.abstained,
        )

        final_answer = draft.answer_text
        final_abstained = draft.abstained
        final_abstain_reason = draft.abstain_reason
        final_citations = draft.citations

        # Fail-closed safety guardrail: never return unverified hallucinated claims in production
        if not draft.abstained and not verification.passed and self.fail_closed_on_unverified:
            final_abstained = True
            final_abstain_reason = (
                "verification_failed:" + ",".join(verification.failure_reasons)
            )
            final_citations = ()
            final_answer = (
                "Përgjigjja u bllokua nga verifikuesi i citimeve pasi nuk u vërtetua plotësisht "
                "kundrejt burimeve të autorizuara."
                if language == "sq"
                else (
                    "Response blocked by the citation verifier because one or more claims or "
                    "quantitative thresholds could not be verified against authorized sources."
                )
            )

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        audit_entry = self.audit.record(
            user=user,
            query_text=query,
            language=language,
            authorized_doc_count=retrieval.authorized_doc_count,
            retrieved_chunk_ids=[h.chunk.chunk_id for h in retrieval.hits],
            cited_chunk_ids=list(verification.cited_chunk_ids),
            seed_entity_ids=[e.entity_id for e in retrieval.seed_entities],
            abstained=final_abstained,
            abstain_reason=final_abstain_reason,
            verification_passed=verification.passed,
            groundedness_score=verification.groundedness_score,
            provider_name=draft.provider_name,
            latency_ms=elapsed_ms,
        )

        return RAGResponse(
            query=query,
            language=language,
            answer=final_answer,
            abstained=final_abstained,
            abstain_reason=final_abstain_reason,
            citations=final_citations,
            policy_alerts=policy_alerts,
            verification=verification,
            retrieval=retrieval,
            audit_event_id=audit_entry.event_id,
            provider_name=draft.provider_name,
            latency_ms=elapsed_ms,
        )

    def get_audit_logs(self, *, limit: int = 50, user_id: str | None = None) -> list[AuditEntry]:
        return self.audit.list_recent(limit=limit, user_id=user_id)

    def verify_audit_integrity(self) -> tuple[bool, str]:
        return self.audit.verify_chain_integrity()

    def simulate_policy_change(
        self,
        user: UserContext,
        doc_id: str,
        proposed_markdown: str,
        *,
        max_hops: int = 2,
    ) -> PolicyChangeSimulation | None:
        return self.diff_engine.simulate_change(
            user,
            doc_id,
            proposed_markdown,
            max_hops=max_hops,
        )

    def run_compliance_audit(
        self,
        user: UserContext,
        *,
        fx_eur_to_all: float = 98.5,
        fx_tolerance_pct: float = 1.0,
    ) -> ComplianceAuditReport:
        return self.conflict_auditor.run_audit(
            user,
            fx_eur_to_all=fx_eur_to_all,
            fx_tolerance_pct=fx_tolerance_pct,
        )

    def plan_multihop_query(
        self,
        user: UserContext,
        query: str,
        *,
        top_k: int = 5,
        as_of_date: str | None = None,
    ) -> QueryPlanResult:
        return self.planner.plan_and_retrieve(user, query, top_k=top_k, as_of_date=as_of_date)

    def compute_graph_topology(
        self,
        user: UserContext,
        *,
        top_k: int = 8,
        as_of_date: str | None = None,
    ) -> GraphTopologyReport:
        return self.analytics.compute_topology(user, top_k=top_k, as_of_date=as_of_date)

    def compute_governance_timeline(self, user: UserContext) -> list[TimelineSnapshot]:
        return self.analytics.compute_timeline(user)

    def export_audit_bundle(
        self,
        user: UserContext,
        *,
        fx_eur_to_all: float = 98.5,
        as_of_date: str | None = None,
        audit_limit: int = 50,
    ) -> dict[str, object]:
        return self.exporter.build_signed_bundle(
            self,
            user,
            fx_eur_to_all=fx_eur_to_all,
            as_of_date=as_of_date,
            audit_limit=audit_limit,
        )
