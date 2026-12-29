"""Clause-level Policy Diff & Quantitative Threshold Change-Impact Simulator."""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass

from veritas_kg.domain.models import Chunk, Document, UserContext
from veritas_kg.graph.engine import KnowledgeGraphEngine
from veritas_kg.ingestion.parser import DocumentIngestionPipeline
from veritas_kg.security.rbac import RBACPolicyEngine
from veritas_kg.storage.sqlite_store import SQLiteKnowledgeStore

_EUR_RE = re.compile(r"\bEUR\s+([0-9][0-9,]*(?:\.[0-9]+)?)\b", re.IGNORECASE)
_ALL_RE = re.compile(r"\b([0-9][0-9,]*)\s+ALL\b", re.IGNORECASE)
_SLA_RE = re.compile(r"\b(\d+)\s+(hours?|calendar days?|business days?|years?)\b", re.IGNORECASE)
_PCT_RE = re.compile(r"\b(\d+(?:\.\d+)?)%")
_RATIO_RE = re.compile(r"\b(\d+(?:\.\d+)?)x\b", re.IGNORECASE)


@dataclass(frozen=True)
class ThresholdDelta:
    """Quantitative shift detected between two versions of the same clause."""

    clause_key: str
    metric_kind: str  # EUR | ALL | SLA | PERCENT | RATIO
    unit: str
    old_value: float
    new_value: float
    delta_pct: float | None
    direction: str  # INCREASED | DECREASED
    risk_classification: str  # HIGH | MEDIUM | LOW


@dataclass(frozen=True)
class ClauseDiff:
    """Structural diff for a single policy clause/section."""

    clause_key: str
    section_path: str
    change_type: str  # ADDED | REMOVED | MODIFIED | UNCHANGED
    old_text: str | None
    new_text: str | None
    unified_diff: str
    threshold_deltas: tuple[ThresholdDelta, ...]


@dataclass(frozen=True)
class PolicyChangeSimulation:
    """Combined textual, quantitative, and graph blast-radius simulation of a policy edit."""

    doc_id: str
    base_version: str
    proposed_version: str
    overall_risk: str  # CRITICAL | HIGH | MEDIUM | LOW | NONE
    summary: str
    clauses_added: int
    clauses_removed: int
    clauses_modified: int
    clause_diffs: tuple[ClauseDiff, ...]
    threshold_deltas: tuple[ThresholdDelta, ...]
    impacted_policy_ids: tuple[str, ...]
    affected_doc_ids: tuple[str, ...]
    impacted_entity_count: int


def _extract_metrics(text: str) -> dict[tuple[str, str], list[float]]:
    """Extract ordered numeric thresholds grouped by (metric_kind, unit)."""
    metrics: dict[tuple[str, str], list[float]] = {}
    for m in _EUR_RE.finditer(text):
        metrics.setdefault(("EUR", "EUR"), []).append(float(m.group(1).replace(",", "")))
    for m in _ALL_RE.finditer(text):
        metrics.setdefault(("ALL", "ALL"), []).append(float(m.group(1).replace(",", "")))
    for m in _SLA_RE.finditer(text):
        unit = m.group(2).lower().rstrip("s")
        metrics.setdefault(("SLA", unit), []).append(float(m.group(1)))
    for m in _PCT_RE.finditer(text):
        metrics.setdefault(("PERCENT", "%"), []).append(float(m.group(1)))
    for m in _RATIO_RE.finditer(text):
        metrics.setdefault(("RATIO", "x"), []).append(float(m.group(1)))
    return metrics


def _compare_clause_thresholds(
    clause_key: str,
    old_text: str,
    new_text: str,
) -> list[ThresholdDelta]:
    old_m = _extract_metrics(old_text)
    new_m = _extract_metrics(new_text)
    deltas: list[ThresholdDelta] = []

    for key in sorted(set(old_m) & set(new_m)):
        kind, unit = key
        old_vals = old_m[key]
        new_vals = new_m[key]
        # Pairwise comparison for values that changed while keeping unchanged anchors intact
        old_rem = list(old_vals)
        new_rem = list(new_vals)
        for v in list(old_rem):
            if v in new_rem:
                old_rem.remove(v)
                new_rem.remove(v)

        for ov, nv in zip(sorted(old_rem), sorted(new_rem)):
            if ov == nv:
                continue
            pct = round(((nv - ov) / ov) * 100.0, 2) if ov != 0 else None
            direction = "INCREASED" if nv > ov else "DECREASED"
            # Relaxing monetary approval ceilings or lengthening escalation SLAs elevates risk
            if kind in ("EUR", "ALL", "RATIO") and nv > ov:
                risk = "HIGH"
            elif kind == "SLA" and unit in ("hour", "calendar day", "business day") and nv > ov:
                risk = "HIGH"
            elif kind == "SLA" and unit == "year" and nv < ov:
                risk = "HIGH"
            else:
                risk = "MEDIUM"

            deltas.append(
                ThresholdDelta(
                    clause_key=clause_key,
                    metric_kind=kind,
                    unit=unit,
                    old_value=ov,
                    new_value=nv,
                    delta_pct=pct,
                    direction=direction,
                    risk_classification=risk,
                )
            )
    return deltas


def _chunks_by_key(chunks: tuple[Chunk, ...]) -> dict[str, Chunk]:
    mapping: dict[str, Chunk] = {}
    for ch in chunks:
        key = ch.clause_id or ch.section_path or ch.chunk_id
        if key in mapping:
            key = f"{key}#{ch.chunk_index}"
        mapping[key] = ch
    return mapping


class PolicyDiffEngine:
    """Computes clause-level diffs, threshold risk shifts, and KG blast radius for policy edits."""

    def __init__(
        self,
        store: SQLiteKnowledgeStore,
        graph: KnowledgeGraphEngine,
        rbac: RBACPolicyEngine,
        pipeline: DocumentIngestionPipeline | None = None,
    ) -> None:
        self.store = store
        self.graph = graph
        self.rbac = rbac
        self.pipeline = pipeline or DocumentIngestionPipeline()

    def simulate_change(
        self,
        user: UserContext,
        doc_id: str,
        proposed_markdown: str,
        *,
        max_hops: int = 2,
    ) -> PolicyChangeSimulation | None:
        """Simulate editing `doc_id` with `proposed_markdown` strictly under `user`'s RBAC scope."""
        active_doc = self.store.get_authorized_document(user, self.rbac, doc_id)
        if active_doc is None:
            return None

        # Reconstruct active chunks from stored document
        active_chunks = tuple(
            ch for ch in self.store.get_authorized_chunks(user, self.rbac) if ch.doc_id == active_doc.doc_id
        )
        proposed_result = self.pipeline.ingest_text(
            proposed_markdown,
            source_path=f"{active_doc.doc_id}_proposed.md",
        )
        proposed_doc: Document = proposed_result.document

        old_map = _chunks_by_key(active_chunks)
        new_map = _chunks_by_key(proposed_result.chunks)
        ordered_keys = list(dict.fromkeys([*old_map.keys(), *new_map.keys()]))

        clause_diffs: list[ClauseDiff] = []
        all_deltas: list[ThresholdDelta] = []
        added = removed = modified = 0

        for key in ordered_keys:
            old_ch = old_map.get(key)
            new_ch = new_map.get(key)
            if old_ch is None and new_ch is not None:
                added += 1
                udiff = "\n".join(
                    difflib.unified_diff(
                        [],
                        new_ch.text.splitlines(),
                        fromfile=f"{active_doc.doc_id} v{active_doc.version}",
                        tofile=f"{proposed_doc.doc_id} v{proposed_doc.version}",
                        lineterm="",
                    )
                )
                clause_diffs.append(
                    ClauseDiff(
                        clause_key=key,
                        section_path=new_ch.section_path,
                        change_type="ADDED",
                        old_text=None,
                        new_text=new_ch.text,
                        unified_diff=udiff,
                        threshold_deltas=(),
                    )
                )
            elif new_ch is None and old_ch is not None:
                removed += 1
                udiff = "\n".join(
                    difflib.unified_diff(
                        old_ch.text.splitlines(),
                        [],
                        fromfile=f"{active_doc.doc_id} v{active_doc.version}",
                        tofile=f"{proposed_doc.doc_id} v{proposed_doc.version}",
                        lineterm="",
                    )
                )
                clause_diffs.append(
                    ClauseDiff(
                        clause_key=key,
                        section_path=old_ch.section_path,
                        change_type="REMOVED",
                        old_text=old_ch.text,
                        new_text=None,
                        unified_diff=udiff,
                        threshold_deltas=(),
                    )
                )
            elif old_ch is not None and new_ch is not None:
                if old_ch.text.strip() == new_ch.text.strip():
                    clause_diffs.append(
                        ClauseDiff(
                            clause_key=key,
                            section_path=new_ch.section_path,
                            change_type="UNCHANGED",
                            old_text=old_ch.text,
                            new_text=new_ch.text,
                            unified_diff="",
                            threshold_deltas=(),
                        )
                    )
                else:
                    modified += 1
                    deltas = _compare_clause_thresholds(key, old_ch.text, new_ch.text)
                    all_deltas.extend(deltas)
                    udiff = "\n".join(
                        difflib.unified_diff(
                            old_ch.text.splitlines(),
                            new_ch.text.splitlines(),
                            fromfile=f"{active_doc.doc_id} v{active_doc.version} ({key})",
                            tofile=f"{proposed_doc.doc_id} v{proposed_doc.version} ({key})",
                            lineterm="",
                        )
                    )
                    clause_diffs.append(
                        ClauseDiff(
                            clause_key=key,
                            section_path=new_ch.section_path,
                            change_type="MODIFIED",
                            old_text=old_ch.text,
                            new_text=new_ch.text,
                            unified_diff=udiff,
                            threshold_deltas=tuple(deltas),
                        )
                    )

        # Graph blast-radius impact under user's RBAC clearance
        policy_entity_id = f"POLICY::{active_doc.doc_id.lower().replace('-', '_')}"
        impact = self.graph.analyze_impact(user, policy_entity_id, max_hops=max_hops)
        impacted_policies = impact.impacted_policy_ids if impact is not None else ()
        affected_docs = impact.affected_doc_ids if impact is not None else (active_doc.doc_id,)
        impacted_count = len(impact.impacted_entities) if impact is not None else 0

        if removed > 0:
            overall_risk = "CRITICAL"
        elif any(d.risk_classification == "HIGH" for d in all_deltas):
            overall_risk = "HIGH"
        elif modified > 0 or added > 0:
            overall_risk = "MEDIUM"
        else:
            overall_risk = "NONE"

        summary = (
            f"{active_doc.doc_id} v{active_doc.version} -> v{proposed_doc.version}: "
            f"+{added} added, -{removed} removed, ~{modified} modified clauses; "
            f"{len(all_deltas)} threshold shift(s); {len(affected_docs)} authorized doc(s) in blast radius."
        )

        return PolicyChangeSimulation(
            doc_id=active_doc.doc_id,
            base_version=active_doc.version,
            proposed_version=proposed_doc.version,
            overall_risk=overall_risk,
            summary=summary,
            clauses_added=added,
            clauses_removed=removed,
            clauses_modified=modified,
            clause_diffs=tuple(clause_diffs),
            threshold_deltas=tuple(all_deltas),
            impacted_policy_ids=impacted_policies,
            affected_doc_ids=affected_docs,
            impacted_entity_count=impacted_count,
        )
