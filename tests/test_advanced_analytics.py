"""Tests for Policy Diff Simulator, FX Parity Conflict Auditor, and Multi-Hop MMR Query Planner."""

from __future__ import annotations

import unittest
from pathlib import Path

from veritas_kg.domain.models import ClearanceLevel
from veritas_kg.engine import VeritasEngine
from veritas_kg.security.rbac import build_user_context

CORPUS_DIR = Path(__file__).resolve().parents[1] / "data" / "corpus"


class TestAdvancedGovernanceEngines(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = VeritasEngine(":memory:")
        self.engine.ingest_directory(CORPUS_DIR)
        self.analyst = build_user_context(
            user_id="adv-analyst",
            tenant_id="fincore-eu",
            roles=["finance_analyst"],
            department="finance",
            clearance=ClearanceLevel.INTERNAL,
        )
        self.auditor = build_user_context(
            user_id="adv-auditor",
            tenant_id="fincore-eu",
            roles=["internal_auditor"],
            department="audit",
            clearance=ClearanceLevel.CONFIDENTIAL,
        )
        self.cfo = build_user_context(
            user_id="adv-cfo",
            tenant_id="fincore-eu",
            roles=["cfo"],
            department="executive",
            clearance=ClearanceLevel.RESTRICTED,
        )

    def tearDown(self) -> None:
        self.engine.close()

    def test_policy_diff_simulator_detects_threshold_relaxation_and_versions(self) -> None:
        fin001_path = CORPUS_DIR / "POL-FIN-001_procurement_approval_matrix.md"
        original_md = fin001_path.read_text(encoding="utf-8")
        proposed_md = original_md.replace("version: 2.3", "version: 2.4").replace(
            "EUR 25,000", "EUR 35,000", 1
        )

        sim_analyst = self.engine.simulate_policy_change(self.analyst, "POL-FIN-001", proposed_md)
        sim_cfo = self.engine.simulate_policy_change(self.cfo, "POL-FIN-001", proposed_md)
        self.assertIsNotNone(sim_analyst)
        self.assertIsNotNone(sim_cfo)
        assert sim_analyst is not None and sim_cfo is not None

        self.assertEqual(sim_analyst.overall_risk, "HIGH")
        self.assertEqual(sim_analyst.clauses_modified, 1)
        self.assertEqual(len(sim_analyst.threshold_deltas), 1)
        delta = sim_analyst.threshold_deltas[0]
        self.assertEqual(delta.old_value, 25000.0)
        self.assertEqual(delta.new_value, 35000.0)
        self.assertEqual(delta.delta_pct, 40.0)
        self.assertEqual(delta.risk_classification, "HIGH")

        # Blast radius strictly respects RBAC
        self.assertNotIn("POL-EXEC-006", sim_analyst.affected_doc_ids)
        self.assertIn("POL-EXEC-006", sim_cfo.affected_doc_ids)

        # Unauthorized user gets None when simulating a RESTRICTED doc
        self.assertIsNone(
            self.engine.simulate_policy_change(self.analyst, "POL-EXEC-006", proposed_md)
        )

        # Committing updated policy appends a second immutable version snapshot
        self.assertEqual(len(self.engine.store.get_document_versions(self.analyst, self.engine.rbac, "POL-FIN-001")), 1)
        self.assertEqual(self.engine.ingest_text(proposed_md, source_path="POL-FIN-001.md"), "updated")
        versions = self.engine.store.get_document_versions(self.analyst, self.engine.rbac, "POL-FIN-001")
        self.assertEqual(len(versions), 2)
        self.assertEqual(versions[0]["version"], "2.4")
        self.assertEqual(versions[1]["version"], "2.3")

    def test_compliance_auditor_detects_all_eur_fx_parity_drift_and_rbac_overrides(self) -> None:
        # At 98.5 ALL/EUR, 2,500,000 ALL = EUR 25,380.71 (+1.52% breach above EUR 25,000)
        report_985 = self.engine.run_compliance_audit(self.analyst, fx_eur_to_all=98.5, fx_tolerance_pct=1.0)
        fx_findings = [f for f in report_985.findings if f.category == "FX_PARITY_DRIFT"]
        self.assertGreaterEqual(len(fx_findings), 2)
        self.assertTrue(any(f.severity == "HIGH" and f.metrics["drift_pct"] > 1.5 for f in fx_findings))

        # Zero leakage: analyst must NEVER see POL-EXEC-006 override finding
        self.assertFalse(any("POL-EXEC-006" in f.title for f in report_985.findings))

        # At exact parity 100.0 ALL/EUR, FX drift is 0.0%
        report_100 = self.engine.run_compliance_audit(self.analyst, fx_eur_to_all=100.0, fx_tolerance_pct=1.0)
        self.assertEqual([f for f in report_100.findings if f.category == "FX_PARITY_DRIFT"], [])

        # CFO sees the POL-EXEC-006 SUPERSEDES POL-FIN-001 override finding
        report_cfo = self.engine.run_compliance_audit(self.cfo, fx_eur_to_all=98.5)
        self.assertTrue(
            any(f.category == "POLICY_OVERRIDE" and "POL-EXEC-006" in f.title for f in report_cfo.findings)
        )

    def test_multihop_query_planner_decomposes_and_finds_kg_bridges(self) -> None:
        compound = (
            "Compare Tier 3 procurement rules in POL-FIN-001 and explain how split orders "
            "are audited under POL-AUD-003"
        )
        plan = self.engine.plan_multihop_query(self.auditor, compound, top_k=5)
        self.assertTrue(plan.decomposed)
        self.assertEqual(len(plan.sub_queries), 2)
        self.assertGreaterEqual(len(plan.bridge_paths), 1)
        docs = {h.chunk.doc_id for h in plan.reranked_hits}
        self.assertIn("POL-FIN-001", docs)
        self.assertIn("POL-AUD-003", docs)
        self.assertNotIn("POL-EXEC-006", docs)


if __name__ == "__main__":
    unittest.main()
