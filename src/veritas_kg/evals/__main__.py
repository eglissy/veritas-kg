"""CLI entry point for running Veritas-KG evaluation & RBAC security benchmarks."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from veritas_kg.config import PROJECT_ROOT
from veritas_kg.engine import VeritasEngine
from veritas_kg.evals.runner import EvalRunner, save_eval_reports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Veritas-KG 32-case bilingual RAG & adversarial RBAC security benchmark."
    )
    parser.add_argument(
        "--corpus-dir",
        type=Path,
        default=PROJECT_ROOT / "data" / "corpus",
        help="Path to the policy Markdown corpus directory.",
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=PROJECT_ROOT / "reports",
        help="Directory where eval_latest.json and eval_summary.md will be written.",
    )
    parser.add_argument("--top-k", type=int, default=5, help="Top-K chunks retrieved per query.")
    parser.add_argument(
        "--save-reports",
        action="store_true",
        help="Write eval_latest.json and eval_summary.md to --reports-dir.",
    )
    args = parser.parse_args(argv)

    with VeritasEngine(":memory:") as engine:
        engine.ingest_directory(args.corpus_dir)
        runner = EvalRunner(engine, top_k=args.top_k)
        report = runner.run()

    print(
        f"Veritas-KG Eval Benchmark | Cases: {report.passed_cases}/{report.total_cases} | "
        f"DocRecall@{report.top_k}: {report.doc_recall_at_k:.4f} | MRR: {report.mrr:.4f} | "
        f"NDCG@{report.top_k}: {report.ndcg_at_k:.4f} | FactHit: {report.fact_hit_rate:.4f} | "
        f"AbstainAcc: {report.abstention_accuracy * 100:.1f}% | "
        f"RBAC Leakage: {report.rbac_leakage_rate * 100:.2f}% | "
        f"AuditChain: {'VALID' if report.audit_chain_valid else 'INVALID'}"
    )

    if args.save_reports:
        json_path, md_path = save_eval_reports(report, args.reports_dir)
        print(f"Saved reports: {json_path} and {md_path}")

    if not report.gates_passed:
        print("QUALITY GATE FAILURES:")
        for failure in report.gate_failures:
            print(f"  - {failure}")
        return 1

    print("ALL QUALITY GATES PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
