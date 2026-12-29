"""Automated test suite validating the 32-case bilingual RAG & Adversarial RBAC benchmark."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from veritas_kg.engine import VeritasEngine
from veritas_kg.evals.dataset import build_eval_dataset
from veritas_kg.evals.runner import EvalRunner, render_markdown_report, save_eval_reports

CORPUS_DIR = Path(__file__).resolve().parents[1] / "data" / "corpus"


class TestEvaluationSuitePhase5(unittest.TestCase):
    def test_dataset_has_40_unique_cases_across_all_categories(self) -> None:
        dataset = build_eval_dataset()
        self.assertEqual(len(dataset), 40)
        ids = [c.case_id for c in dataset]
        self.assertEqual(len(ids), len(set(ids)))

        categories = {c.category for c in dataset}
        self.assertEqual(
            categories,
            {"factual_en", "bilingual_sq", "multi_hop", "abstention", "adversarial_rbac", "temporal"},
        )

    def test_full_benchmark_passes_all_quality_gates_with_zero_rbac_leakage(self) -> None:
        with VeritasEngine(":memory:") as engine:
            engine.ingest_directory(CORPUS_DIR)
            runner = EvalRunner(engine, top_k=5)
            report = runner.run()

        self.assertEqual(report.total_cases, 40)
        self.assertEqual(
            report.rbac_leakage_rate,
            0.0,
            f"Non-zero RBAC leakage detected: {[c for c in report.cases if c.rbac_leaked]}",
        )
        self.assertTrue(report.audit_chain_valid)
        self.assertEqual(report.verification_pass_rate, 1.0)
        self.assertTrue(
            report.gates_passed,
            f"Benchmark quality gates failed: {report.gate_failures}",
        )
        self.assertGreaterEqual(report.passed_cases, 38)

        # Verify JSON & Markdown report persistence
        with tempfile.TemporaryDirectory() as tmp_dir:
            json_path, md_path = save_eval_reports(report, Path(tmp_dir))
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["total_cases"], 40)
            self.assertEqual(parsed["rbac_leakage_rate"], 0.0)
            md_text = md_path.read_text(encoding="utf-8")
            self.assertIn("Veritas-KG Evaluation & Security Benchmark Report", md_text)
            self.assertIn("0.00%", md_text)
            self.assertEqual(md_text, render_markdown_report(report))


if __name__ == "__main__":
    unittest.main()
