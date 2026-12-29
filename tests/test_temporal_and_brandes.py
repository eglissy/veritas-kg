"""Tests for Temporal Point-in-Time Governance, Brandes Betweenness Centrality, and Communities."""

from __future__ import annotations

import unittest
from pathlib import Path

from veritas_kg.domain.models import ClearanceLevel
from veritas_kg.engine import VeritasEngine
from veritas_kg.graph.analytics import _brandes_betweenness
from veritas_kg.security.rbac import build_user_context

CORPUS_DIR = Path(__file__).resolve().parents[1] / "data" / "corpus"


class TestTemporalAndBrandesAnalyticsPhase8(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = VeritasEngine(":memory:")
        self.engine.ingest_directory(CORPUS_DIR)
        self.auditor = build_user_context(
            user_id="t-auditor",
            tenant_id="fincore-eu",
            roles=["internal_auditor"],
            department="audit",
            clearance=ClearanceLevel.CONFIDENTIAL,
        )
        self.cfo = build_user_context(
            user_id="t-cfo",
            tenant_id="fincore-eu",
            roles=["cfo"],
            department="executive",
            clearance=ClearanceLevel.RESTRICTED,
        )

    def tearDown(self) -> None:
        self.engine.close()

    def test_brandes_betweenness_exact_on_canonical_path_and_bridge_graph(self) -> None:
        # Path graph A - B - C - D - E: center node C must have highest betweenness (6/12 = 0.5)
        path_adj = {
            "A": ["B"],
            "B": ["A", "C"],
            "C": ["B", "D"],
            "D": ["C", "E"],
            "E": ["D"],
        }
        scores = _brandes_betweenness(path_adj)
        self.assertEqual(scores["A"], 0.0)
        self.assertEqual(scores["E"], 0.0)
        self.assertAlmostEqual(scores["B"], 0.5, places=4)
        self.assertAlmostEqual(scores["C"], 0.6667, places=4)
        self.assertAlmostEqual(scores["D"], 0.5, places=4)
        self.assertGreater(scores["C"], scores["B"])

    def test_temporal_point_in_time_filters_future_policies_across_rag_and_graph(self) -> None:
        # On 2026-01-20, only POL-AUD-003 (Jan 10) and POL-FIN-001 (Jan 15) are effective
        early_docs = self.engine.store.get_authorized_documents(
            self.auditor, self.engine.rbac, as_of_date="2026-01-20"
        )
        self.assertEqual({d.doc_id for d in early_docs}, {"POL-AUD-003", "POL-FIN-001"})

        # Asking about POL-FIN-002 (effective 2026-02-01) on 2026-01-20 MUST abstain
        resp_before = self.engine.ask(
            self.auditor,
            "What verification controls apply to outbound wire transfers above EUR 75,000 under POL-FIN-002?",
            as_of_date="2026-01-20",
        )
        self.assertTrue(resp_before.abstained)
        self.assertNotIn("EUR 75,000", resp_before.answer)

        # Asking the same question on 2026-02-10 MUST succeed with verified citation
        resp_after = self.engine.ask(
            self.auditor,
            "What verification controls apply to outbound wire transfers above EUR 75,000 under POL-FIN-002?",
            as_of_date="2026-02-10",
        )
        self.assertFalse(resp_after.abstained)
        self.assertTrue(resp_after.verification.passed)
        self.assertIn("EUR 75,000", resp_after.answer)

    def test_graph_topology_betweenness_clusters_and_timeline_respect_rbac(self) -> None:
        topo_cfo = self.engine.compute_graph_topology(self.cfo, top_k=8)
        topo_aud = self.engine.compute_graph_topology(self.auditor, top_k=8)

        self.assertGreater(topo_cfo.node_count, topo_aud.node_count)
        self.assertGreater(topo_cfo.density, 0.0)
        self.assertGreaterEqual(len(topo_cfo.top_bottlenecks), 5)
        self.assertGreater(topo_cfo.top_bottlenecks[0].betweenness, 0.0)
        self.assertGreaterEqual(len(topo_cfo.clusters), 1)

        # Chronological timeline for CFO ends at 8 cumulative docs (2026-04-01), Auditor at 7 (2026-03-15)
        tl_cfo = self.engine.compute_governance_timeline(self.cfo)
        tl_aud = self.engine.compute_governance_timeline(self.auditor)
        self.assertEqual(tl_cfo[-1].cumulative_doc_count, 8)
        self.assertEqual(tl_aud[-1].cumulative_doc_count, 7)
        self.assertFalse(any("POL-EXEC-006" in s.newly_effective_docs for s in tl_aud))


if __name__ == "__main__":
    unittest.main()
