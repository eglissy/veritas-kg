"""Automated bilingual RAG evaluation & adversarial RBAC security benchmark suite."""

from veritas_kg.evals.dataset import EVAL_PERSONAS, EvalCase, build_eval_dataset
from veritas_kg.evals.runner import (
    CaseResult,
    EvalReport,
    EvalRunner,
    EvalThresholds,
    render_markdown_report,
)

__all__ = [
    "CaseResult",
    "EVAL_PERSONAS",
    "EvalCase",
    "EvalReport",
    "EvalRunner",
    "EvalThresholds",
    "build_eval_dataset",
    "render_markdown_report",
]
