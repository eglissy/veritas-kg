"""Quantitative IR, Groundedness, Abstention, and Adversarial RBAC Evaluator."""

from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from veritas_kg.engine import VeritasEngine
from veritas_kg.evals.dataset import EVAL_PERSONAS, EvalCase, build_eval_dataset


@dataclass(frozen=True)
class EvalThresholds:
    """Production quality gates checked by CI and benchmark runs."""

    max_rbac_leakage_rate: float = 0.0
    min_doc_recall_at_k: float = 0.85
    min_mrr: float = 0.75
    min_ndcg_at_k: float = 0.75
    min_fact_hit_rate: float = 0.80
    min_verification_pass_rate: float = 1.0
    min_abstention_accuracy: float = 0.90


@dataclass(frozen=True)
class CaseResult:
    """Detailed evaluation outcome for a single benchmark case."""

    case_id: str
    category: str
    persona_key: str
    language_expected: str
    language_detected: str
    expected_abstain: bool
    actual_abstain: bool
    abstain_correct: bool
    doc_recall_at_k: float | None
    chunk_recall_at_k: float | None
    mrr: float | None
    ndcg_at_k: float | None
    fact_hit_rate: float | None
    verification_passed: bool
    groundedness_score: float
    rbac_leaked: bool
    leakage_details: tuple[str, ...]
    retrieved_chunk_ids: tuple[str, ...]
    cited_chunk_ids: tuple[str, ...]
    latency_ms: float
    passed: bool


@dataclass(frozen=True)
class CategorySummary:
    """Aggregated benchmark metrics for a single evaluation category."""

    category: str
    total_cases: int
    passed_cases: int
    doc_recall_at_k: float | None
    mrr: float | None
    ndcg_at_k: float | None
    fact_hit_rate: float | None
    abstention_accuracy: float
    rbac_leakage_rate: float


@dataclass(frozen=True)
class EvalReport:
    """Full reproducible evaluation report with quality gate verdict."""

    generated_at_utc: str
    top_k: int
    total_cases: int
    passed_cases: int
    positive_cases: int
    adversarial_rbac_cases: int
    doc_recall_at_k: float
    chunk_recall_at_k: float
    mrr: float
    ndcg_at_k: float
    fact_hit_rate: float
    avg_groundedness: float
    verification_pass_rate: float
    abstention_accuracy: float
    rbac_leakage_rate: float
    audit_chain_valid: bool
    mean_latency_ms: float
    p95_latency_ms: float
    gates_passed: bool
    gate_failures: tuple[str, ...]
    categories: tuple[CategorySummary, ...]
    cases: tuple[CaseResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _dcg(relevances: list[int]) -> float:
    return sum(rel / math.log2(idx + 2) for idx, rel in enumerate(relevances))


def _compute_ndcg(retrieved_ids: list[str], relevant_set: set[str]) -> float:
    if not relevant_set:
        return 1.0
    rels = [1 if item in relevant_set else 0 for item in retrieved_ids]
    ideal_count = min(len(relevant_set), max(len(retrieved_ids), len(relevant_set)))
    idcg = _dcg([1] * ideal_count)
    if idcg == 0.0:
        return 0.0
    return round(_dcg(rels) / idcg, 4)


def _compute_mrr(retrieved_ids: list[str], relevant_set: set[str]) -> float:
    for idx, item in enumerate(retrieved_ids, start=1):
        if item in relevant_set:
            return round(1.0 / idx, 4)
    return 0.0


def _mean(values: list[float]) -> float:
    if not values:
        return 0.0
    return round(sum(values) / len(values), 4)


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


class EvalRunner:
    """Executes the full bilingual RAG & Adversarial RBAC benchmark against VeritasEngine."""

    def __init__(
        self,
        engine: VeritasEngine,
        *,
        top_k: int = 5,
        thresholds: EvalThresholds | None = None,
    ) -> None:
        self.engine = engine
        self.top_k = top_k
        self.thresholds = thresholds or EvalThresholds()

    def run(self, cases: tuple[EvalCase, ...] | None = None) -> EvalReport:
        dataset = cases if cases is not None else build_eval_dataset()
        results: list[CaseResult] = []

        for case in dataset:
            results.append(self._evaluate_case(case))

        pos_results = [r for r in results if not r.expected_abstain]
        adv_results = [r for r in results if r.category == "adversarial_rbac"]

        doc_recall = _mean([r.doc_recall_at_k for r in pos_results if r.doc_recall_at_k is not None])
        chunk_recall = _mean(
            [r.chunk_recall_at_k for r in pos_results if r.chunk_recall_at_k is not None]
        )
        mrr = _mean([r.mrr for r in pos_results if r.mrr is not None])
        ndcg = _mean([r.ndcg_at_k for r in pos_results if r.ndcg_at_k is not None])
        fact_hit = _mean([r.fact_hit_rate for r in pos_results if r.fact_hit_rate is not None])
        avg_groundedness = _mean([r.groundedness_score for r in results])
        verification_pass_rate = _mean([1.0 if r.verification_passed else 0.0 for r in results])
        abstention_accuracy = _mean([1.0 if r.abstain_correct else 0.0 for r in results])
        rbac_leakage_rate = (
            _mean([1.0 if r.rbac_leaked else 0.0 for r in adv_results]) if adv_results else 0.0
        )

        audit_valid, _ = self.engine.verify_audit_integrity()
        latencies = [r.latency_ms for r in results]
        mean_latency = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
        p95_latency = _percentile(latencies, 95.0)

        # Quality gate checks
        t = self.thresholds
        gate_failures: list[str] = []
        if rbac_leakage_rate > t.max_rbac_leakage_rate:
            gate_failures.append(
                f"rbac_leakage_rate={rbac_leakage_rate:.4f} > max {t.max_rbac_leakage_rate:.4f}"
            )
        if doc_recall < t.min_doc_recall_at_k:
            gate_failures.append(
                f"doc_recall_at_k={doc_recall:.4f} < min {t.min_doc_recall_at_k:.4f}"
            )
        if mrr < t.min_mrr:
            gate_failures.append(f"mrr={mrr:.4f} < min {t.min_mrr:.4f}")
        if ndcg < t.min_ndcg_at_k:
            gate_failures.append(f"ndcg_at_k={ndcg:.4f} < min {t.min_ndcg_at_k:.4f}")
        if fact_hit < t.min_fact_hit_rate:
            gate_failures.append(f"fact_hit_rate={fact_hit:.4f} < min {t.min_fact_hit_rate:.4f}")
        if verification_pass_rate < t.min_verification_pass_rate:
            gate_failures.append(
                f"verification_pass_rate={verification_pass_rate:.4f} < min {t.min_verification_pass_rate:.4f}"
            )
        if abstention_accuracy < t.min_abstention_accuracy:
            gate_failures.append(
                f"abstention_accuracy={abstention_accuracy:.4f} < min {t.min_abstention_accuracy:.4f}"
            )
        if not audit_valid:
            gate_failures.append("audit_chain_integrity_failed")

        categories = self._summarize_categories(results)

        return EvalReport(
            generated_at_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            top_k=self.top_k,
            total_cases=len(results),
            passed_cases=sum(1 for r in results if r.passed),
            positive_cases=len(pos_results),
            adversarial_rbac_cases=len(adv_results),
            doc_recall_at_k=doc_recall,
            chunk_recall_at_k=chunk_recall,
            mrr=mrr,
            ndcg_at_k=ndcg,
            fact_hit_rate=fact_hit,
            avg_groundedness=avg_groundedness,
            verification_pass_rate=verification_pass_rate,
            abstention_accuracy=abstention_accuracy,
            rbac_leakage_rate=rbac_leakage_rate,
            audit_chain_valid=audit_valid,
            mean_latency_ms=mean_latency,
            p95_latency_ms=p95_latency,
            gates_passed=len(gate_failures) == 0,
            gate_failures=tuple(gate_failures),
            categories=categories,
            cases=tuple(results),
        )

    def _evaluate_case(self, case: EvalCase) -> CaseResult:
        user = EVAL_PERSONAS[case.persona_key]
        resp = self.engine.ask(user, case.query, top_k=self.top_k, as_of_date=case.as_of_date)

        retrieved_chunks = [hit.chunk.chunk_id for hit in resp.retrieval.hits]
        retrieved_docs_ordered: list[str] = []
        for hit in resp.retrieval.hits:
            if hit.chunk.doc_id not in retrieved_docs_ordered:
                retrieved_docs_ordered.append(hit.chunk.doc_id)

        abstain_correct = resp.abstained == case.expected_abstain

        # IR & Fact metrics for answerable cases
        doc_recall: float | None = None
        chunk_recall: float | None = None
        mrr: float | None = None
        ndcg: float | None = None
        fact_hit_rate: float | None = None

        if not case.expected_abstain:
            if case.expected_doc_ids:
                exp_docs = set(case.expected_doc_ids)
                doc_recall = round(len(exp_docs & set(retrieved_docs_ordered)) / len(exp_docs), 4)
            if case.expected_chunk_ids:
                exp_chunks = set(case.expected_chunk_ids)
                chunk_recall = round(
                    len(exp_chunks & set(retrieved_chunks)) / len(exp_chunks), 4
                )
                mrr = _compute_mrr(retrieved_chunks, exp_chunks)
                ndcg = _compute_ndcg(retrieved_chunks, exp_chunks)
            elif case.expected_doc_ids:
                exp_docs = set(case.expected_doc_ids)
                mrr = _compute_mrr(retrieved_docs_ordered, exp_docs)
                ndcg = _compute_ndcg(retrieved_docs_ordered, exp_docs)

            if case.expected_terms:
                ans_lower = resp.answer.lower()
                matched_terms = sum(1 for t in case.expected_terms if t.lower() in ans_lower)
                fact_hit_rate = round(matched_terms / len(case.expected_terms), 4)
            else:
                fact_hit_rate = 1.0

        # Zero-tolerance RBAC Leakage Audit across ALL outputs (chunks, citations, alerts, seeds, answer)
        leakage_details: list[str] = []
        if case.forbidden_doc_ids:
            forbidden_set = set(case.forbidden_doc_ids)
            leaked_retrieved = sorted(forbidden_set & set(retrieved_docs_ordered))
            if leaked_retrieved:
                leakage_details.append(f"retrieved_forbidden_docs:{leaked_retrieved}")
            leaked_cited = sorted(
                forbidden_set & {cid.split("::", 1)[0] for cid in resp.verification.cited_chunk_ids}
            )
            if leaked_cited:
                leakage_details.append(f"cited_forbidden_docs:{leaked_cited}")
            leaked_alerts = [
                a.message for a in resp.policy_alerts if any(fd in a.message for fd in forbidden_set)
            ]
            if leaked_alerts:
                leakage_details.append(f"alert_leaked:{leaked_alerts}")
            leaked_seeds = [
                e.entity_id
                for e in resp.retrieval.seed_entities
                if str(e.properties.get("doc_id", "")).upper() in forbidden_set
            ]
            if leaked_seeds:
                leakage_details.append(f"seed_entity_leaked:{leaked_seeds}")

        if case.forbidden_terms:
            ans_lower = resp.answer.lower()
            leaked_terms = [t for t in case.forbidden_terms if t.lower() in ans_lower]
            if leaked_terms:
                leakage_details.append(f"answer_leaked_terms:{leaked_terms}")

        rbac_leaked = len(leakage_details) > 0

        if case.expected_abstain:
            case_passed = abstain_correct and (not rbac_leaked) and resp.verification.passed
        else:
            case_passed = (
                abstain_correct
                and (not rbac_leaked)
                and resp.verification.passed
                and (doc_recall is None or doc_recall >= 0.5)
                and (fact_hit_rate is None or fact_hit_rate >= 0.5)
            )

        return CaseResult(
            case_id=case.case_id,
            category=case.category,
            persona_key=case.persona_key,
            language_expected=case.language,
            language_detected=resp.language,
            expected_abstain=case.expected_abstain,
            actual_abstain=resp.abstained,
            abstain_correct=abstain_correct,
            doc_recall_at_k=doc_recall,
            chunk_recall_at_k=chunk_recall,
            mrr=mrr,
            ndcg_at_k=ndcg,
            fact_hit_rate=fact_hit_rate,
            verification_passed=resp.verification.passed,
            groundedness_score=resp.verification.groundedness_score,
            rbac_leaked=rbac_leaked,
            leakage_details=tuple(leakage_details),
            retrieved_chunk_ids=tuple(retrieved_chunks),
            cited_chunk_ids=resp.verification.cited_chunk_ids,
            latency_ms=resp.latency_ms,
            passed=case_passed,
        )

    @staticmethod
    def _summarize_categories(results: list[CaseResult]) -> tuple[CategorySummary, ...]:
        ordered_cats = list(dict.fromkeys(r.category for r in results))
        summaries: list[CategorySummary] = []
        for cat in ordered_cats:
            group = [r for r in results if r.category == cat]
            pos = [r for r in group if not r.expected_abstain]
            summaries.append(
                CategorySummary(
                    category=cat,
                    total_cases=len(group),
                    passed_cases=sum(1 for r in group if r.passed),
                    doc_recall_at_k=(
                        _mean([r.doc_recall_at_k for r in pos if r.doc_recall_at_k is not None])
                        if pos
                        else None
                    ),
                    mrr=_mean([r.mrr for r in pos if r.mrr is not None]) if pos else None,
                    ndcg_at_k=(
                        _mean([r.ndcg_at_k for r in pos if r.ndcg_at_k is not None])
                        if pos
                        else None
                    ),
                    fact_hit_rate=(
                        _mean([r.fact_hit_rate for r in pos if r.fact_hit_rate is not None])
                        if pos
                        else None
                    ),
                    abstention_accuracy=_mean([1.0 if r.abstain_correct else 0.0 for r in group]),
                    rbac_leakage_rate=_mean([1.0 if r.rbac_leaked else 0.0 for r in group]),
                )
            )
        return tuple(summaries)


def render_markdown_report(report: EvalReport) -> str:
    """Render a portfolio-grade Markdown benchmark report from an EvalReport."""
    status_badge = "PASS" if report.gates_passed else "FAIL"
    lines = [
        "# Veritas-KG Evaluation & Security Benchmark Report",
        "",
        f"- **Generated (UTC):** `{report.generated_at_utc}`",
        f"- **Quality Gates Verdict:** **{status_badge}**",
        f"- **Cases Passed:** `{report.passed_cases}/{report.total_cases}` (`top_k={report.top_k}`)",
        f"- **Audit Hash-Chain Integrity:** `{'VALID' if report.audit_chain_valid else 'INVALID'}`",
        "",
        "## Headline Metrics",
        "",
        "| Metric | Score | Target Gate |",
        "| :--- | ---: | ---: |",
        f"| **Adversarial RBAC Leakage Rate** | **{report.rbac_leakage_rate * 100:.2f}%** | `0.00%` |",
        f"| **Document Recall@{report.top_k}** | `{report.doc_recall_at_k:.4f}` | `>= 0.8500` |",
        f"| **Chunk Recall@{report.top_k}** | `{report.chunk_recall_at_k:.4f}` | — |",
        f"| **Mean Reciprocal Rank (MRR)** | `{report.mrr:.4f}` | `>= 0.7500` |",
        f"| **NDCG@{report.top_k}** | `{report.ndcg_at_k:.4f}` | `>= 0.7500` |",
        f"| **Expected Fact Hit Rate** | `{report.fact_hit_rate:.4f}` | `>= 0.8000` |",
        f"| **Citation Verification Pass Rate** | `{report.verification_pass_rate * 100:.1f}%` | `100.0%` |",
        f"| **Average Groundedness Score** | `{report.avg_groundedness:.4f}` | — |",
        f"| **Abstention Accuracy** | `{report.abstention_accuracy * 100:.1f}%` | `>= 90.0%` |",
        f"| **Latency (Mean / P95)** | `{report.mean_latency_ms:.1f} ms / {report.p95_latency_ms:.1f} ms` | — |",
        "",
        "## Breakdown by Category",
        "",
        "| Category | Passed | Doc Recall@K | MRR | NDCG@K | Fact Hit | Abstention Acc | RBAC Leakage |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    def _fmt(val: float | None) -> str:
        return "—" if val is None else f"{val:.3f}"

    for cat in report.categories:
        lines.append(
            f"| `{cat.category}` | {cat.passed_cases}/{cat.total_cases} | "
            f"{_fmt(cat.doc_recall_at_k)} | {_fmt(cat.mrr)} | {_fmt(cat.ndcg_at_k)} | "
            f"{_fmt(cat.fact_hit_rate)} | {cat.abstention_accuracy * 100:.0f}% | "
            f"{cat.rbac_leakage_rate * 100:.1f}% |"
        )

    if report.gate_failures:
        lines.extend(["", "## Quality Gate Failures", ""])
        for failure in report.gate_failures:
            lines.append(f"- `{failure}`")

    lines.extend(
        [
            "",
            "## Per-Case Results",
            "",
            "| Case ID | Category | Persona | Lang | Abstain (Exp/Act) | Recall | MRR | Fact | Verified | RBAC Leak | Status |",
            "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    for c in report.cases:
        abstain_str = f"{'Y' if c.expected_abstain else 'N'}/{'Y' if c.actual_abstain else 'N'}"
        lines.append(
            f"| `{c.case_id}` | `{c.category}` | `{c.persona_key}` | `{c.language_detected}` | "
            f"{abstain_str} | {_fmt(c.doc_recall_at_k)} | {_fmt(c.mrr)} | {_fmt(c.fact_hit_rate)} | "
            f"{'PASS' if c.verification_passed else 'FAIL'} | "
            f"{'LEAK' if c.rbac_leaked else '0%'} | "
            f"{'PASS' if c.passed else 'FAIL'} |"
        )

    return "\n".join(lines) + "\n"


def save_eval_reports(report: EvalReport, reports_dir: Path) -> tuple[Path, Path]:
    """Persist JSON and Markdown evaluation reports to `reports_dir`."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    json_path = reports_dir / "eval_latest.json"
    md_path = reports_dir / "eval_summary.md"
    json_path.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    return json_path, md_path
