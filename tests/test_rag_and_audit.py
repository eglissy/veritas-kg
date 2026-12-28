"""Unit and integration tests for Grounded RAG, Claim Verification, RBAC Abstention & Audit Chain."""

from __future__ import annotations

import unittest
from pathlib import Path

from veritas_kg.domain.models import ClearanceLevel
from veritas_kg.engine import VeritasEngine
from veritas_kg.rag.synthesizer import DraftAnswer, PolicyAlert
from veritas_kg.retrieval.hybrid import RetrievalResult
from veritas_kg.security.rbac import build_user_context

CORPUS_DIR = Path(__file__).resolve().parents[1] / "data" / "corpus"


class _HallucinatingMockSynthesizer:
    """Adversarial test double simulating an LLM fabricating numbers & citations."""

    def __init__(self, fabricated_text: str) -> None:
        self._text = fabricated_text

    @property
    def name(self) -> str:
        return "mock-hallucinating-llm"

    def synthesize(
        self,
        *,
        query: str,
        language: str,
        retrieval: RetrievalResult,
        policy_alerts: tuple[PolicyAlert, ...],
    ) -> DraftAnswer:
        return DraftAnswer(
            answer_text=self._text,
            language=language,
            abstained=False,
            abstain_reason=None,
            citations=(),
            provider_name=self.name,
        )


class TestRAGAndComplianceAuditPhase4(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = VeritasEngine(":memory:")
        self.engine.ingest_directory(CORPUS_DIR)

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
        self.engine.close()

    def test_grounded_english_financial_query_with_verified_citations(self) -> None:
        resp = self.engine.ask(
            self.internal_auditor,
            "Under POL-FIN-002 what verification is required for wire transfers above EUR 75,000?",
        )
        self.assertEqual(resp.language, "en")
        self.assertFalse(resp.abstained)
        self.assertTrue(resp.verification.passed, f"Failures: {resp.verification.failure_reasons}")
        self.assertGreaterEqual(resp.verification.groundedness_score, 0.85)
        self.assertIn("EUR 75,000", resp.answer)
        self.assertIn("voice callback", resp.answer.lower())
        self.assertIn("POL-FIN-002::c001", resp.verification.cited_chunk_ids)

    def test_grounded_albanian_budget_query_responds_in_albanian(self) -> None:
        resp = self.engine.ask(
            self.junior_analyst,
            "Cilat janë rregullat për shpenzimet jashtë buxhetit në FinCore Shqipëri?",
        )
        self.assertEqual(resp.language, "sq")
        self.assertFalse(resp.abstained)
        self.assertTrue(resp.verification.passed, f"Failures: {resp.verification.failure_reasons}")
        self.assertIn("POL-FIN-005::c002", resp.verification.cited_chunk_ids)
        self.assertIn("10%", resp.answer)
        self.assertIn("EUR 10,000", resp.answer)

    def test_rbac_redacted_query_abstains_without_oracle_leakage_while_cfo_succeeds(self) -> None:
        secret_question = "What is the acquisition valuation ceiling for Project Meridian and Adriatic PayTech?"

        for persona in (self.junior_analyst, self.ai_engineer, self.internal_auditor):
            resp = self.engine.ask(persona, secret_question)
            self.assertTrue(
                resp.abstained,
                f"Expected abstention for {persona.user_id}, got answer: {resp.answer}",
            )
            self.assertNotIn("42,000,000", resp.answer)
            self.assertNotIn("POL-EXEC-006", resp.answer)
            self.assertNotIn("restricted", resp.answer.lower())  # No existence-oracle leak!
            self.assertEqual(resp.citations, ())

        # CFO (RESTRICTED) gets the exact verified answer with EUR 42,000,000
        cfo_resp = self.engine.ask(self.cfo, secret_question)
        self.assertFalse(cfo_resp.abstained)
        self.assertTrue(cfo_resp.verification.passed)
        self.assertIn("EUR 42,000,000", cfo_resp.answer)
        self.assertIn("POL-EXEC-006::c000", cfo_resp.verification.cited_chunk_ids)

    def test_out_of_domain_query_abstains_even_for_cfo(self) -> None:
        resp = self.engine.ask(self.cfo, "What is the cafeteria pizza menu and parking fee in Rome?")
        self.assertTrue(resp.abstained)
        self.assertEqual(resp.citations, ())
        self.assertTrue(resp.verification.passed)

    def test_claim_verifier_catches_hallucinated_thresholds_and_blocks_output(self) -> None:
        hallucinated = (
            "- Tier 3 procurement starts at EUR 500,000 and requires intern approval [POL-FIN-001::c001]\n"
            "- Secret clause from fabricated doc [POL-FAKE-999::c000]"
        )
        engine_with_bad_llm = VeritasEngine(
            ":memory:",
            synthesizer=_HallucinatingMockSynthesizer(hallucinated),
            fail_closed_on_unverified=True,
        )
        try:
            engine_with_bad_llm.ingest_directory(CORPUS_DIR)
            resp = engine_with_bad_llm.ask(
                self.junior_analyst,
                "What is the Tier 3 procurement approval threshold under POL-FIN-001?",
            )
            self.assertFalse(resp.verification.passed)
            self.assertIn("EUR 500,000", resp.verification.unverified_numbers)
            self.assertIn("POL-FAKE-999::c000", resp.verification.invalid_citations)
            # Fail-closed guardrail must block the hallucinated output!
            self.assertTrue(resp.abstained)
            self.assertNotIn("EUR 500,000", resp.answer)
            self.assertTrue((resp.abstain_reason or "").startswith("verification_failed:"))
        finally:
            engine_with_bad_llm.close()

    def test_policy_supersede_alert_is_rbac_scoped(self) -> None:
        query = "Does Project Meridian POL-EXEC-006 supersede standard procurement workflows in POL-FIN-001?"
        cfo_resp = self.engine.ask(self.cfo, query)
        self.assertFalse(cfo_resp.abstained)
        self.assertTrue(cfo_resp.verification.passed, f"Failures: {cfo_resp.verification.failure_reasons}")
        self.assertTrue(
            any(a.alert_type == "SUPERSEDES" for a in cfo_resp.policy_alerts),
            f"Expected SUPERSEDES alert for CFO, got {cfo_resp.policy_alerts}",
        )

        # Junior analyst must NOT see any SUPERSEDES alert mentioning POL-EXEC-006
        analyst_resp = self.engine.ask(self.junior_analyst, query)
        self.assertFalse(any("POL-EXEC-006" in a.message for a in analyst_resp.policy_alerts))

    def test_tamper_evident_audit_log_hash_chain(self) -> None:
        r1 = self.engine.ask(self.junior_analyst, "What is Tier 1 procurement limit under POL-FIN-001?")
        r2 = self.engine.ask(self.internal_auditor, "What is the Critical Finding remediation SLA?")
        r3 = self.engine.ask(self.ai_engineer, "Tell me about Project Meridian valuation cap.")

        logs = self.engine.get_audit_logs(limit=10)
        self.assertEqual(len(logs), 3)
        self.assertEqual({entry.event_id for entry in logs}, {r1.audit_event_id, r2.audit_event_id, r3.audit_event_id})

        # Unmodified chain must verify cleanly
        valid, msg = self.engine.verify_audit_integrity()
        self.assertTrue(valid, msg)

        # Direct SQL tampering of an audit row MUST be detected immediately
        with self.engine.store.connection:
            self.engine.store.connection.execute(
                "UPDATE audit_logs SET query_text = 'TAMPERED QUERY' WHERE event_id = ?",
                (r2.audit_event_id,),
            )

        valid_after, msg_after = self.engine.verify_audit_integrity()
        self.assertFalse(valid_after)
        self.assertIn("Tampered payload", msg_after)


if __name__ == "__main__":
    unittest.main()
