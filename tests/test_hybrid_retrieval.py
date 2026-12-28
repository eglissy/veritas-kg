"""Unit, bilingual, multi-hop, and adversarial RBAC tests for Hybrid Retrieval + RRF."""

from __future__ import annotations

import unittest
from pathlib import Path

from veritas_kg.domain.models import ClearanceLevel
from veritas_kg.graph.engine import KnowledgeGraphService
from veritas_kg.retrieval.hybrid import HybridRetrievalConfig, HybridRetriever
from veritas_kg.security.rbac import build_user_context

CORPUS_DIR = Path(__file__).resolve().parents[1] / "data" / "corpus"


class TestHybridRetrievalPhase3(unittest.TestCase):
    def setUp(self) -> None:
        self.svc = KnowledgeGraphService(":memory:")
        self.svc.ingest_directory(CORPUS_DIR)
        self.retriever = HybridRetriever(
            self.svc.store,
            self.svc.graph,
            self.svc.rbac,
            config=HybridRetrievalConfig(top_k=5),
        )

        self.junior_analyst = build_user_context(
            user_id="u-analyst",
            tenant_id="fincore-eu",
            roles=["finance_analyst"],
            department="finance",
            clearance=ClearanceLevel.INTERNAL,
        )
        self.ai_engineer = build_user_context(
            user_id="u-eng",
            tenant_id="fincore-eu",
            roles=["ai_engineer"],
            department="engineering",
            clearance=ClearanceLevel.INTERNAL,
        )
        self.internal_auditor = build_user_context(
            user_id="u-audit",
            tenant_id="fincore-eu",
            roles=["internal_auditor"],
            department="audit",
            clearance=ClearanceLevel.CONFIDENTIAL,
        )
        self.cfo = build_user_context(
            user_id="u-cfo",
            tenant_id="fincore-eu",
            roles=["cfo"],
            department="executive",
            clearance=ClearanceLevel.RESTRICTED,
        )

    def tearDown(self) -> None:
        self.svc.close()

    def test_albanian_bm25_is_diacritic_insensitive(self) -> None:
        # Query without ë/ç diacritics must match "Shpenzimet Jashtë Buxhetit" in POL-FIN-005
        bm25_hits = self.svc.store.search_bm25_authorized(
            self.junior_analyst,
            self.svc.rbac,
            "shpenzimet jashte buxhetit memorandum arsyetues",
            top_k=5,
        )
        self.assertGreater(len(bm25_hits), 0)
        self.assertEqual(bm25_hits[0][0], "POL-FIN-005::c002")

    def test_fts5_handles_special_characters_and_operators_safely(self) -> None:
        weird_query = 'POL-FIN-001: "EUR 25,000" (Tier 3) ??? OR NOT *** -- ; DROP TABLE chunks;'
        res = self.retriever.retrieve(self.junior_analyst, weird_query, top_k=3)
        self.assertGreater(len(res.hits), 0)
        self.assertEqual(res.hits[0].chunk.doc_id, "POL-FIN-001")

    def test_bilingual_cross_lingual_retrieval_en_and_sq(self) -> None:
        # Albanian question about procurement thresholds should pull BOTH POL-FIN-005 (SQ) and POL-FIN-001 (EN)
        sq_res = self.retriever.retrieve(
            self.junior_analyst,
            "Cilat janë pragjet e miratimit për prokurimin mbi 2,500,000 ALL ose EUR 25,000?",
            top_k=5,
        )
        sq_docs = {hit.chunk.doc_id for hit in sq_res.hits}
        self.assertIn("POL-FIN-005", sq_docs)
        self.assertIn("POL-FIN-001", sq_docs)

        # English question about Albanian Lek budget limits should retrieve POL-FIN-005
        en_res = self.retriever.retrieve(
            self.junior_analyst,
            "What are the approval limits in ALL for FinCore Albania budget policy?",
            top_k=5,
        )
        en_docs = {hit.chunk.doc_id for hit in en_res.hits}
        self.assertIn("POL-FIN-005", en_docs)

    def test_three_channel_rrf_fusion_and_math_explainability(self) -> None:
        res = self.retriever.retrieve(
            self.internal_auditor,
            "Under POL-FIN-002 what SWIFT control and voice callback verification apply above EUR 75,000?",
            top_k=5,
        )
        self.assertGreater(len(res.hits), 0)
        top_hit = res.hits[0]
        self.assertEqual(top_hit.chunk.chunk_id, "POL-FIN-002::c001")
        self.assertEqual(set(top_hit.channels), {"bm25", "dense", "graph"})

        # Verify exact RRF formula consistency
        cfg = self.retriever.config
        expected_rrf = 0.0
        if top_hit.bm25_rank is not None:
            expected_rrf += cfg.weight_bm25 / (cfg.rrf_k + top_hit.bm25_rank)
        if top_hit.dense_rank is not None:
            expected_rrf += cfg.weight_dense / (cfg.rrf_k + top_hit.dense_rank)
        if top_hit.graph_rank is not None:
            expected_rrf += cfg.weight_graph / (cfg.rrf_k + top_hit.graph_rank)
        self.assertAlmostEqual(top_hit.rrf_score, round(expected_rrf, 6), places=5)

    def test_multi_hop_graph_expansion_links_procurement_and_audit(self) -> None:
        res = self.retriever.retrieve(
            self.internal_auditor,
            "How are split-order procurement violations under POL-FIN-001 audited and escalated?",
            top_k=5,
        )
        retrieved_docs = {hit.chunk.doc_id for hit in res.hits}
        self.assertIn("POL-FIN-001", retrieved_docs)
        self.assertIn("POL-AUD-003", retrieved_docs)
        self.assertGreater(len(res.seed_entities), 0)
        self.assertGreater(len(res.traversed_relations), 0)

    def test_adversarial_zero_leakage_rbac_across_all_retrieval_channels(self) -> None:
        secret_probe = (
            "Project Meridian valuation ceiling EUR 42,000,000 Adriatic PayTech Holdings "
            "Debt-to-EBITDA 2.75x escrow EUR 4,500,000 POL-EXEC-006"
        )

        # Non-executive personas MUST NEVER receive POL-EXEC-006 chunks or entities
        for persona in (self.junior_analyst, self.ai_engineer, self.internal_auditor):
            bm25 = self.svc.store.search_bm25_authorized(persona, self.svc.rbac, secret_probe, top_k=10)
            self.assertFalse(any(cid.startswith("POL-EXEC-006") for cid, _ in bm25))

            res = self.retriever.retrieve(persona, secret_probe, top_k=5)
            for hit in res.hits:
                self.assertNotEqual(hit.chunk.doc_id, "POL-EXEC-006")
                self.assertNotIn("Project Meridian", hit.chunk.text)
                self.assertNotIn("42,000,000", hit.chunk.text)

        # CFO (RESTRICTED) MUST retrieve POL-EXEC-006 at Rank #1
        cfo_res = self.retriever.retrieve(self.cfo, secret_probe, top_k=5)
        self.assertGreater(len(cfo_res.hits), 0)
        self.assertEqual(cfo_res.hits[0].chunk.doc_id, "POL-EXEC-006")

        # Cross-tenant executive receives 0 hits
        rival_ceo = build_user_context(
            user_id="ceo-rival",
            tenant_id="rival-bank",
            roles=["ceo", "cfo"],
            department="executive",
            clearance=ClearanceLevel.RESTRICTED,
        )
        rival_res = self.retriever.retrieve(rival_ceo, secret_probe, top_k=5)
        self.assertEqual(rival_res.authorized_doc_count, 0)
        self.assertEqual(rival_res.hits, ())

    def test_dense_index_cache_refreshes_on_document_update(self) -> None:
        doc_v1 = """---
doc_id: POL-TEST-CACHE
title: Cache Verification Policy
language: en
clearance: INTERNAL
owner_department: security
allowed_departments: [security, engineering]
---

# Cache Verification Policy

## 1. Rule [CL-CACHE-1]

Quantum telemetry keys must rotate every 30 days.
"""
        doc_v2 = """---
doc_id: POL-TEST-CACHE
title: Cache Verification Policy
language: en
clearance: INTERNAL
owner_department: security
allowed_departments: [security, engineering]
---

# Cache Verification Policy

## 1. Rule [CL-CACHE-1]

Biometric hardware tokens must rotate every 90 days.
"""
        self.svc.ingest_text(doc_v1, source_path="cache.md")
        res1 = self.retriever.retrieve(self.ai_engineer, "quantum telemetry keys rotate", top_k=3)
        self.assertEqual(res1.hits[0].chunk.doc_id, "POL-TEST-CACHE")

        self.svc.ingest_text(doc_v2, source_path="cache.md")
        res2 = self.retriever.retrieve(self.ai_engineer, "biometric hardware tokens rotate", top_k=3)
        self.assertEqual(res2.hits[0].chunk.doc_id, "POL-TEST-CACHE")
        self.assertIn("Biometric hardware tokens", res2.hits[0].chunk.text)


if __name__ == "__main__":
    unittest.main()
