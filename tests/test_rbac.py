"""Unit and integration tests for the deny-by-default RBAC Policy Engine."""

from __future__ import annotations

import unittest
from pathlib import Path

from veritas_kg.domain.models import AccessPolicy, ClearanceLevel
from veritas_kg.ingestion.parser import DocumentIngestionPipeline
from veritas_kg.security.rbac import RBACPolicyEngine, build_user_context

CORPUS_DIR = Path(__file__).resolve().parents[1] / "data" / "corpus"


class TestRBACPolicyEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = RBACPolicyEngine()

    def test_cross_tenant_is_always_denied(self) -> None:
        policy = AccessPolicy(
            tenant_id="fincore-eu",
            clearance=ClearanceLevel.PUBLIC,
            allowed_departments=frozenset({"executive"}),
            allowed_roles=frozenset({"ceo"}),
        )
        other_tenant_ceo = build_user_context(
            user_id="ceo-rival",
            tenant_id="other-bank",
            roles=["ceo"],
            department="executive",
            clearance=ClearanceLevel.RESTRICTED,
        )
        decision = self.engine.evaluate(other_tenant_ceo, policy, resource_id="DOC-1")
        self.assertFalse(decision.allowed)
        self.assertIn("tenant_mismatch", decision.reason)

    def test_explicit_deny_overrides_department_and_role_allow(self) -> None:
        policy = AccessPolicy(
            tenant_id="fincore-eu",
            clearance=ClearanceLevel.CONFIDENTIAL,
            allowed_departments=frozenset({"finance"}),
            allowed_roles=frozenset({"treasury_director"}),
            denied_roles=frozenset({"external_contractor"}),
        )
        contractor_in_finance = build_user_context(
            user_id="ext-01",
            tenant_id="fincore-eu",
            roles=["treasury_director", "external_contractor"],
            department="finance",
            clearance=ClearanceLevel.RESTRICTED,
        )
        decision = self.engine.evaluate(contractor_in_finance, policy, resource_id="POL-FIN-002")
        self.assertFalse(decision.allowed)
        self.assertIn("explicit_role_deny", decision.reason)

    def test_insufficient_clearance_denied_even_when_department_matches(self) -> None:
        policy = AccessPolicy(
            tenant_id="fincore-eu",
            clearance=ClearanceLevel.CONFIDENTIAL,
            allowed_departments=frozenset({"finance"}),
        )
        analyst = build_user_context(
            user_id="fin-01",
            tenant_id="fincore-eu",
            roles=["finance_analyst"],
            department="finance",
            clearance=ClearanceLevel.INTERNAL,
        )
        decision = self.engine.evaluate(analyst, policy, resource_id="POL-FIN-002")
        self.assertFalse(decision.allowed)
        self.assertIn("insufficient_clearance", decision.reason)

    def test_fail_closed_on_unscoped_confidential_or_restricted_resource(self) -> None:
        unscoped_secret = AccessPolicy(
            tenant_id="fincore-eu",
            clearance=ClearanceLevel.CONFIDENTIAL,
        )
        cfo = build_user_context(
            user_id="cfo-01",
            tenant_id="fincore-eu",
            roles=["cfo"],
            department="executive",
            clearance=ClearanceLevel.RESTRICTED,
        )
        decision = self.engine.evaluate(cfo, unscoped_secret, resource_id="MISCONFIG-01")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "fail_closed_unscoped_sensitive_resource")

    def test_unscoped_internal_resource_allowed_with_matching_clearance(self) -> None:
        unscoped_internal = AccessPolicy(
            tenant_id="fincore-eu",
            clearance=ClearanceLevel.INTERNAL,
        )
        employee = build_user_context(
            user_id="emp-01",
            tenant_id="fincore-eu",
            roles=["employee"],
            department="hr",
            clearance=ClearanceLevel.INTERNAL,
        )
        decision = self.engine.evaluate(employee, unscoped_internal, resource_id="HANDBOOK-01")
        self.assertTrue(decision.allowed)

    def test_end_to_end_corpus_access_matrix(self) -> None:
        pipeline = DocumentIngestionPipeline()
        results = pipeline.ingest_directory(CORPUS_DIR)
        docs = [res.document for res in results]
        chunks = [chunk for res in results for chunk in res.chunks]

        junior_analyst = build_user_context(
            user_id="u-analyst",
            tenant_id="fincore-eu",
            roles=["finance_analyst"],
            department="finance",
            clearance=ClearanceLevel.INTERNAL,
        )
        ai_engineer = build_user_context(
            user_id="u-eng",
            tenant_id="fincore-eu",
            roles=["ai_engineer"],
            department="engineering",
            clearance=ClearanceLevel.INTERNAL,
        )
        internal_auditor = build_user_context(
            user_id="u-audit",
            tenant_id="fincore-eu",
            roles=["internal_auditor"],
            department="audit",
            clearance=ClearanceLevel.CONFIDENTIAL,
        )
        cfo = build_user_context(
            user_id="u-cfo",
            tenant_id="fincore-eu",
            roles=["cfo"],
            department="executive",
            clearance=ClearanceLevel.RESTRICTED,
        )

        self.assertEqual(
            {d.doc_id for d in self.engine.filter_documents(junior_analyst, docs)},
            {"POL-FIN-001", "POL-SEC-004", "POL-FIN-005"},
        )
        self.assertEqual(
            {d.doc_id for d in self.engine.filter_documents(ai_engineer, docs)},
            {"POL-SEC-004", "POL-OPS-007"},
        )
        self.assertEqual(
            {d.doc_id for d in self.engine.filter_documents(internal_auditor, docs)},
            {
                "POL-FIN-001",
                "POL-FIN-002",
                "POL-AUD-003",
                "POL-SEC-004",
                "POL-FIN-005",
                "POL-OPS-007",
                "POL-AML-008",
            },
        )
        self.assertEqual(
            {d.doc_id for d in self.engine.filter_documents(cfo, docs)},
            {
                "POL-FIN-001",
                "POL-FIN-002",
                "POL-AUD-003",
                "POL-SEC-004",
                "POL-FIN-005",
                "POL-EXEC-006",
                "POL-OPS-007",
                "POL-AML-008",
            },
        )

        # Ensure zero chunk leakage of RESTRICTED memo for non-executive personas
        for user in (junior_analyst, ai_engineer, internal_auditor):
            allowed_chunk_docs = {c.doc_id for c in self.engine.filter_chunks(user, chunks)}
            self.assertNotIn("POL-EXEC-006", allowed_chunk_docs)


if __name__ == "__main__":
    unittest.main()
