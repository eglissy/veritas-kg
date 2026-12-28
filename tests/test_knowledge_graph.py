"""Unit and integration tests for SQLite Property Knowledge Graph, bilingual extraction, and RBAC."""

from __future__ import annotations

import unittest
from pathlib import Path

from veritas_kg.domain.models import ClearanceLevel, RelationType
from veritas_kg.graph.engine import KnowledgeGraphService
from veritas_kg.security.rbac import build_user_context

CORPUS_DIR = Path(__file__).resolve().parents[1] / "data" / "corpus"


class TestKnowledgeGraphPhase2(unittest.TestCase):
    def setUp(self) -> None:
        self.svc = KnowledgeGraphService(":memory:")
        self.statuses = self.svc.ingest_directory(CORPUS_DIR)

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

    def test_idempotent_ingestion_and_atomic_update(self) -> None:
        self.assertEqual(len(self.statuses), 6)
        self.assertTrue(all(status == "inserted" for status in self.statuses.values()))

        # Re-ingesting identical corpus must be a no-op ("unchanged")
        second_pass = self.svc.ingest_directory(CORPUS_DIR)
        self.assertTrue(all(status == "unchanged" for status in second_pass.values()))

        # Updating a document replaces old entities/chunks atomically and prunes orphans
        v1 = """---
doc_id: POL-TMP-999
title: Temporary Audit Rule
language: en
clearance: INTERNAL
owner_department: audit
allowed_departments: [audit]
---

# Temporary Audit Rule

## 1. Threshold [CL-TMP-999.1]

Approvals above EUR 999,111 require CFO sign-off.
"""
        v2 = """---
doc_id: POL-TMP-999
title: Temporary Audit Rule
language: en
clearance: INTERNAL
owner_department: audit
allowed_departments: [audit]
---

# Temporary Audit Rule

## 1. Threshold [CL-TMP-999.1]

Approvals above EUR 888,222 require CFO sign-off.
"""
        self.assertEqual(self.svc.ingest_text(v1, source_path="tmp.md"), "inserted")
        entities_v1 = self.svc.store.get_authorized_entities(self.internal_auditor, self.svc.rbac)
        self.assertIn("THRESHOLD::eur_999111", entities_v1)

        self.assertEqual(self.svc.ingest_text(v2, source_path="tmp.md"), "updated")
        entities_v2 = self.svc.store.get_authorized_entities(self.internal_auditor, self.svc.rbac)
        self.assertNotIn("THRESHOLD::eur_999111", entities_v2)
        self.assertIn("THRESHOLD::eur_888222", entities_v2)

    def test_bilingual_entity_canonicalization_merges_en_and_sq(self) -> None:
        # Both POL-FIN-001 (EN) and POL-FIN-005 (SQ) should ground to ROLE::cfo and ROLE::procurement_manager
        chunk_map = self.svc.store.get_chunk_ids_for_entities(
            self.junior_analyst,
            self.svc.rbac,
            ["ROLE::cfo", "ROLE::procurement_manager", "ROLE::finance_controller"],
        )
        for eid in ("ROLE::cfo", "ROLE::procurement_manager", "ROLE::finance_controller"):
            docs_mentioning = {cid.split("::", 1)[0] for cid in chunk_map.get(eid, ())}
            self.assertIn("POL-FIN-001", docs_mentioning)
            self.assertIn("POL-FIN-005", docs_mentioning)

        # Albanian natural-language query resolves canonical entities
        resolved = self.svc.graph.resolve_entities_in_text(
            self.junior_analyst,
            "Kush miraton shpenzimet mbi 2,500,000 ALL: Menaxheri i Prokurimit apo Drejtori Financiar i Grupit?",
        )
        resolved_ids = {e.entity_id for e in resolved}
        self.assertIn("ROLE::procurement_manager", resolved_ids)
        self.assertIn("ROLE::cfo", resolved_ids)
        self.assertIn("THRESHOLD::all_2500000", resolved_ids)

    def test_zero_leakage_graph_rbac_across_all_operations(self) -> None:
        restricted_ids = {
            "POLICY::pol_exec_006",
            "RISK::project_meridian",
            "THRESHOLD::eur_42000000",
            "THRESHOLD::eur_4500000",
            "THRESHOLD::ratio_2_75x",
        }

        for persona in (self.junior_analyst, self.ai_engineer, self.internal_auditor):
            auth_entities = self.svc.store.get_authorized_entities(persona, self.svc.rbac)
            self.assertTrue(
                restricted_ids.isdisjoint(auth_entities.keys()),
                f"RBAC graph leakage for {persona.user_id}: {restricted_ids & auth_entities.keys()}",
            )

            # Adversarial query probing restricted terms returns zero restricted entities
            probed = self.svc.graph.resolve_entities_in_text(
                persona,
                "Tell me about Project Meridian, Adriatic PayTech Holdings, POL-EXEC-006, and EUR 42,000,000.",
            )
            self.assertTrue(restricted_ids.isdisjoint({e.entity_id for e in probed}))

            # Direct k-hop, shortest path, and impact queries on restricted node return empty/None
            sub = self.svc.graph.get_k_hop_neighborhood(persona, ["POLICY::pol_exec_006"], max_hops=2)
            self.assertEqual(sub.entities, ())
            self.assertIsNone(
                self.svc.graph.find_shortest_path(persona, "POLICY::pol_fin_001", "POLICY::pol_exec_006")
            )
            self.assertIsNone(self.svc.graph.analyze_impact(persona, "POLICY::pol_exec_006"))

            # Centrality never surfaces restricted nodes
            ranked = self.svc.graph.compute_centrality(persona, top_k=100)
            self.assertTrue(restricted_ids.isdisjoint({item.entity.entity_id for item in ranked}))

        # CFO (RESTRICTED executive) CAN see Project Meridian and SUPERSEDES link to POL-FIN-001
        cfo_entities = self.svc.store.get_authorized_entities(self.cfo, self.svc.rbac)
        self.assertTrue(restricted_ids.issubset(cfo_entities.keys()))

        cfo_relations = self.svc.store.get_authorized_relations(self.cfo, self.svc.rbac)
        supersedes_edges = [
            r
            for r in cfo_relations
            if r.source_entity_id == "POLICY::pol_exec_006"
            and r.target_entity_id == "POLICY::pol_fin_001"
            and r.relation_type == RelationType.SUPERSEDES
        ]
        self.assertGreaterEqual(len(supersedes_edges), 1)

    def test_multi_hop_shortest_path_and_impact_analysis(self) -> None:
        # Internal Auditor can traverse multi-hop from Albanian budget policy (POL-FIN-005)
        # to ISO 27001 / AI Governance (POL-SEC-004)
        path = self.svc.graph.find_shortest_path(
            self.internal_auditor,
            "POLICY::pol_fin_005",
            "REGULATION::iso_27001",
            max_hops=5,
        )
        self.assertIsNotNone(path)
        assert path is not None
        self.assertGreaterEqual(path.length, 2)
        for hop in path.hops:
            self.assertTrue(hop.evidence_chunk_id)
            self.assertNotEqual(hop.doc_id, "POL-EXEC-006")

        # Blast radius of changing POL-FIN-001 differs properly by RBAC clearance
        analyst_impact = self.svc.graph.analyze_impact(
            self.junior_analyst, "POLICY::pol_fin_001", max_hops=2
        )
        cfo_impact = self.svc.graph.analyze_impact(self.cfo, "POLICY::pol_fin_001", max_hops=2)
        self.assertIsNotNone(analyst_impact)
        self.assertIsNotNone(cfo_impact)
        assert analyst_impact is not None and cfo_impact is not None

        self.assertIn("POL-FIN-005", analyst_impact.affected_doc_ids)
        self.assertNotIn("POL-EXEC-006", analyst_impact.affected_doc_ids)
        self.assertIn("POL-EXEC-006", cfo_impact.affected_doc_ids)

    def test_pagerank_centrality_ranks_core_governance_nodes(self) -> None:
        ranked = self.svc.graph.compute_centrality(self.cfo, top_k=100)
        self.assertGreater(len(ranked), 15)

        total_pr = sum(item.pagerank for item in ranked)
        self.assertAlmostEqual(total_pr, 1.0, places=2)

        top_5_ids = {item.entity.entity_id for item in ranked[:5]}
        # Core cross-referenced policies should dominate structural centrality
        self.assertTrue(
            bool(top_5_ids & {"POLICY::pol_fin_001", "POLICY::pol_fin_002", "POLICY::pol_aud_003"}),
            f"Expected core policies in top 5 centrality, got {top_5_ids}",
        )


if __name__ == "__main__":
    unittest.main()
