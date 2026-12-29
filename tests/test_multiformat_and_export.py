"""Tests for Multi-Format Ingestion (JSON, TXT, PDF) and Cryptographically Sealed Audit Exports."""

from __future__ import annotations

import base64
import json
import unittest
from pathlib import Path

from veritas_kg.api.app import create_app
from veritas_kg.audit.exporter import verify_bundle_seal
from veritas_kg.domain.models import ClearanceLevel
from veritas_kg.engine import VeritasEngine
from veritas_kg.ingestion.loaders import build_minimal_pdf, extract_text_from_pdf_bytes
from veritas_kg.security.rbac import build_user_context
from test_api import _asgi_request

CORPUS_DIR = Path(__file__).resolve().parents[1] / "data" / "corpus"


class TestMultiFormatAndSealedExportPhase9(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = VeritasEngine(":memory:")
        self.engine.ingest_directory(CORPUS_DIR)
        self.analyst = build_user_context(
            user_id="p9-analyst",
            tenant_id="fincore-eu",
            roles=["finance_analyst"],
            department="finance",
            clearance=ClearanceLevel.INTERNAL,
        )
        self.cfo = build_user_context(
            user_id="p9-cfo",
            tenant_id="fincore-eu",
            roles=["cfo"],
            department="executive",
            clearance=ClearanceLevel.RESTRICTED,
        )

    def tearDown(self) -> None:
        self.engine.close()

    def test_json_and_compressed_pdf_ingestion_into_kg_and_rag(self) -> None:
        # 1. Structured JSON policy ingestion
        json_policy = {
            "doc_id": "POL-TAX-009",
            "title": "Cross-Border VAT Reconciliation Standard",
            "language": "en",
            "version": "1.0",
            "effective_date": "2026-04-10",
            "owner_department": "finance",
            "tenant_id": "fincore-eu",
            "clearance": "INTERNAL",
            "allowed_departments": ["finance", "audit"],
            "allowed_roles": ["finance_analyst", "cfo"],
            "sections": [
                {
                    "heading": "1. Monthly VAT Threshold",
                    "clause_id": "CL-TAX-009.1",
                    "body": "VAT variances exceeding EUR 12,500 require Finance Controller review within 5 business days.",
                }
            ],
        }
        status_json = self.engine.ingest_bytes(
            filename="POL-TAX-009.json",
            raw_bytes=json.dumps(json_policy).encode("utf-8"),
        )
        self.assertEqual(status_json, "inserted")

        resp_json = self.engine.ask(self.analyst, "What VAT variance threshold requires Finance Controller review in POL-TAX-009?")
        self.assertFalse(resp_json.abstained)
        self.assertTrue(resp_json.verification.passed)
        self.assertIn("EUR 12,500", resp_json.answer)

        # 2. FlateDecode compressed binary PDF ingestion
        pdf_bytes = build_minimal_pdf(
            [
                "FinCore Capital Reserve Directive",
                "Emergency liquidity buffers below EUR 3,200,000 must be escalated to the CFO within 6 hours.",
            ],
            compress=True,
        )
        extracted = extract_text_from_pdf_bytes(pdf_bytes)
        self.assertIn("EUR 3,200,000", extracted)

        status_pdf = self.engine.ingest_bytes(
            filename="POL-CAP-010.pdf",
            raw_bytes=pdf_bytes,
            metadata_overrides={
                "doc_id": "POL-CAP-010",
                "title": "Emergency Liquidity Buffer Directive",
                "owner_department": "finance",
                "clearance": "INTERNAL",
                "allowed_departments": ["finance", "executive"],
            },
        )
        self.assertEqual(status_pdf, "inserted")

        resp_pdf = self.engine.ask(self.analyst, "What emergency liquidity buffer limit applies in POL-CAP-010?")
        self.assertFalse(resp_pdf.abstained)
        self.assertTrue(resp_pdf.verification.passed)
        self.assertIn("EUR 3,200,000", resp_pdf.answer)
        self.assertIn("6 hours", resp_pdf.answer)

    def test_signed_audit_bundle_respects_rbac_and_detects_tampering(self) -> None:
        self.engine.ask(self.analyst, "What is Tier 1 procurement limit under POL-FIN-001?")
        self.engine.ask(self.cfo, "What is the acquisition valuation ceiling for Project Meridian?")

        analyst_bundle = self.engine.export_audit_bundle(self.analyst, fx_eur_to_all=98.5)
        cfo_bundle = self.engine.export_audit_bundle(self.cfo, fx_eur_to_all=98.5)

        # Zero leakage: analyst bundle must NOT contain POL-EXEC-006 or CFO's restricted query
        analyst_doc_ids = {d["doc_id"] for d in analyst_bundle["payload"]["authorized_documents"]}
        self.assertNotIn("POL-EXEC-006", analyst_doc_ids)
        self.assertNotIn("POL-AML-008", analyst_doc_ids)
        analyst_serialized = json.dumps(analyst_bundle)
        self.assertNotIn("Project Meridian", analyst_serialized)
        self.assertNotIn("42,000,000", analyst_serialized)

        cfo_doc_ids = {d["doc_id"] for d in cfo_bundle["payload"]["authorized_documents"]}
        self.assertIn("POL-EXEC-006", cfo_doc_ids)
        self.assertIn("POL-AML-008", cfo_doc_ids)

        # Cryptographic seal verification
        valid, msg = verify_bundle_seal(analyst_bundle)
        self.assertTrue(valid, msg)

        # Tampering even one field invalidates the SHA-256 seal immediately
        tampered = json.loads(json.dumps(analyst_bundle))
        tampered["payload"]["compliance_audit"]["fx_eur_to_all"] = 100.0
        valid_after, msg_after = verify_bundle_seal(tampered)
        self.assertFalse(valid_after)
        self.assertIn("Tampered bundle", msg_after)

        # Markdown dossier rendering includes SHA-256 seal
        md = self.engine.exporter.render_markdown_dossier(cfo_bundle)
        self.assertIn(cfo_bundle["bundle_sha256"], md)
        self.assertIn("Brandes Betweenness", md)

    def test_upload_and_export_endpoints_over_asgi(self) -> None:
        app = create_app(db_path=":memory:", corpus_dir=CORPUS_DIR)
        try:
            pdf_bytes = build_minimal_pdf(
                ["Quarterly stress test losses above EUR 1,800,000 require Risk Committee review."],
                compress=True,
            )
            s_up, _, b_up = _asgi_request(
                app,
                "POST",
                "/api/v1/ingest/upload",
                json_body={
                    "filename": "POL-STRESS-011.pdf",
                    "content_base64": base64.b64encode(pdf_bytes).decode("ascii"),
                    "metadata_overrides": {
                        "doc_id": "POL-STRESS-011",
                        "owner_department": "finance",
                        "clearance": "INTERNAL",
                        "allowed_departments": ["finance", "audit"],
                    },
                },
            )
            self.assertEqual(s_up, 200)
            self.assertEqual(json.loads(b_up)["status"], "inserted")

            user_json = {
                "user_id": "api-cfo",
                "tenant_id": "fincore-eu",
                "roles": ["cfo"],
                "department": "executive",
                "clearance": "RESTRICTED",
                "preferred_language": "en",
            }
            s_json, _, b_json = _asgi_request(
                app,
                "POST",
                "/api/v1/audit/export",
                json_body={"user": user_json, "format": "json", "fx_eur_to_all": 98.5},
            )
            self.assertEqual(s_json, 200)
            bundle = json.loads(b_json)
            ok, _ = verify_bundle_seal(bundle)
            self.assertTrue(ok)

            s_md, hdrs, b_md = _asgi_request(
                app,
                "POST",
                "/api/v1/audit/export",
                json_body={"user": user_json, "format": "markdown", "fx_eur_to_all": 98.5},
            )
            self.assertEqual(s_md, 200)
            self.assertIn("text/markdown", hdrs.get("content-type", ""))
            self.assertIn(b"Veritas-KG Compliance & Governance Audit Dossier", b_md)
        finally:
            app.state.close_engine()


if __name__ == "__main__":
    unittest.main()
