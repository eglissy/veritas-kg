"""RBAC-scoped Compliance Contradiction, FX Parity Drift, and Control Gap Auditor."""

from __future__ import annotations

import re
from dataclasses import dataclass

from veritas_kg.domain.models import EntityType, RelationType, UserContext
from veritas_kg.graph.engine import KnowledgeGraphEngine
from veritas_kg.security.rbac import RBACPolicyEngine
from veritas_kg.storage.sqlite_store import SQLiteKnowledgeStore

# Matches direct Albanian Lek <-> Euro equivalence pairs without crossing range bounds, e.g.:
# "500,000 ALL ose EUR 5,000", "2,500,000 ALL ose mbi EUR 25,000", "500,000 ALL / EUR 5,000"
_PAIRED_ALL_EUR_RE = re.compile(
    r"(?P<all>[0-9][0-9,]*)\s+ALL\s*(?:ose(?:\s+mbi)?|or|/|=|\()\s*EUR\s+(?P<eur>[0-9][0-9,]*(?:\.[0-9]+)?)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ComplianceFinding:
    """Single programmatically detected governance, FX parity, or control-gap finding."""

    finding_id: str
    category: str  # FX_PARITY_DRIFT | POLICY_OVERRIDE | CONTROL_COVERAGE_GAP
    severity: str  # CRITICAL | HIGH | MEDIUM | INFO
    title: str
    description: str
    doc_ids: tuple[str, ...]
    evidence_chunk_ids: tuple[str, ...]
    metrics: dict[str, float | str]


@dataclass(frozen=True)
class ComplianceAuditReport:
    """RBAC-scoped programmatic audit report across the user's authorized policy graph."""

    user_id: str
    clearance: str
    fx_eur_to_all: float
    authorized_doc_count: int
    total_findings: int
    high_or_critical_count: int
    findings: tuple[ComplianceFinding, ...]


class ComplianceConflictAuditor:
    """Audits authorized policies & KG for FX threshold drift, policy overrides, and control gaps."""

    def __init__(
        self,
        store: SQLiteKnowledgeStore,
        graph: KnowledgeGraphEngine,
        rbac: RBACPolicyEngine,
    ) -> None:
        self.store = store
        self.graph = graph
        self.rbac = rbac

    def run_audit(
        self,
        user: UserContext,
        *,
        fx_eur_to_all: float = 98.5,
        fx_tolerance_pct: float = 1.0,
    ) -> ComplianceAuditReport:
        """Run all compliance checks strictly within `user`'s RBAC-authorized view."""
        if fx_eur_to_all <= 0:
            raise ValueError("fx_eur_to_all must be positive.")

        auth_docs = self.store.get_authorized_documents(user, self.rbac)
        auth_chunks = self.store.get_authorized_chunks(user, self.rbac)
        auth_entities = self.store.get_authorized_entities(user, self.rbac)
        auth_relations = self.store.get_authorized_relations(user, self.rbac)

        findings: list[ComplianceFinding] = []
        seq = 1

        # 1. Cross-Currency (ALL <-> EUR) FX Parity Drift Audit
        for chunk in auth_chunks:
            for line in chunk.text.splitlines():
                for match in _PAIRED_ALL_EUR_RE.finditer(line):
                    all_amt = float(match.group("all").replace(",", ""))
                    eur_cap = float(match.group("eur").replace(",", ""))
                    if eur_cap <= 0:
                        continue
                    implied_eur = all_amt / fx_eur_to_all
                    diff_eur = implied_eur - eur_cap
                    drift_pct = (diff_eur / eur_cap) * 100.0
                    if abs(drift_pct) >= fx_tolerance_pct:
                        breaches_ceiling = diff_eur > 0
                        severity = "HIGH" if breaches_ceiling else "MEDIUM"
                        direction = "exceeds" if breaches_ceiling else "undershoots"
                        findings.append(
                            ComplianceFinding(
                                finding_id=f"COMP-{seq:03d}",
                                category="FX_PARITY_DRIFT",
                                severity=severity,
                                title=(
                                    f"FX Parity Drift ({chunk.doc_id}): "
                                    f"{int(all_amt):,} ALL vs EUR {int(eur_cap):,}"
                                ),
                                description=(
                                    f"At {fx_eur_to_all:.2f} ALL/EUR, {int(all_amt):,} ALL equals "
                                    f"EUR {implied_eur:,.2f}, which {direction} the group ceiling "
                                    f"of EUR {eur_cap:,.2f} by EUR {abs(diff_eur):,.2f} "
                                    f"({drift_pct:+.2f}%)."
                                ),
                                doc_ids=(chunk.doc_id,),
                                evidence_chunk_ids=(chunk.chunk_id,),
                                metrics={
                                    "all_amount": all_amt,
                                    "eur_ceiling": eur_cap,
                                    "fx_rate": fx_eur_to_all,
                                    "implied_eur": round(implied_eur, 2),
                                    "drift_eur": round(diff_eur, 2),
                                    "drift_pct": round(drift_pct, 2),
                                },
                            )
                        )
                        seq += 1

        # 2. Active Policy Overrides (SUPERSEDES / CONFLICTS_WITH in authorized subgraph)
        seen_overrides: set[tuple[str, str, str]] = set()
        for rel in auth_relations:
            if rel.relation_type in (RelationType.SUPERSEDES, RelationType.CONFLICTS_WITH):
                key = (rel.relation_type.value, rel.source_entity_id, rel.target_entity_id)
                if key in seen_overrides:
                    continue
                seen_overrides.add(key)
                src = auth_entities.get(rel.source_entity_id)
                dst = auth_entities.get(rel.target_entity_id)
                src_name = src.canonical_name if src else rel.source_entity_id
                dst_name = dst.canonical_name if dst else rel.target_entity_id
                findings.append(
                    ComplianceFinding(
                        finding_id=f"COMP-{seq:03d}",
                        category="POLICY_OVERRIDE",
                        severity="HIGH" if rel.relation_type == RelationType.CONFLICTS_WITH else "MEDIUM",
                        title=f"{rel.relation_type.value}: {src_name} -> {dst_name}",
                        description=(
                            f"Authorized governance edge indicates '{src_name}' "
                            f"{rel.relation_type.value.lower()} '{dst_name}' "
                            f"(evidence: {rel.evidence_chunk_id})."
                        ),
                        doc_ids=(rel.doc_id,),
                        evidence_chunk_ids=(rel.evidence_chunk_id,),
                        metrics={"relation_type": rel.relation_type.value, "confidence": rel.confidence},
                    )
                )
                seq += 1

        # 3. Control Coverage Gaps (RISK nodes missing MITIGATES control or ESCALATES_TO owner)
        mitigated_risks = {
            rel.target_entity_id
            for rel in auth_relations
            if rel.relation_type == RelationType.MITIGATES
        }
        escalated_risks = {
            rel.source_entity_id
            for rel in auth_relations
            if rel.relation_type == RelationType.ESCALATES_TO
        }
        risk_entities = [e for e in auth_entities.values() if e.entity_type == EntityType.RISK]
        risk_chunks = self.store.get_chunk_ids_for_entities(
            user, self.rbac, [r.entity_id for r in risk_entities]
        )

        for risk in sorted(risk_entities, key=lambda e: e.entity_id):
            has_ctrl = risk.entity_id in mitigated_risks
            has_esc = risk.entity_id in escalated_risks
            if not has_ctrl or not has_esc:
                missing_parts = []
                if not has_ctrl:
                    missing_parts.append("mitigating control edge (MITIGATES)")
                if not has_esc:
                    missing_parts.append("escalation owner edge (ESCALATES_TO)")
                cids = tuple(risk_chunks.get(risk.entity_id, ()))
                dids = tuple(sorted({c.split("::", 1)[0] for c in cids}))
                findings.append(
                    ComplianceFinding(
                        finding_id=f"COMP-{seq:03d}",
                        category="CONTROL_COVERAGE_GAP",
                        severity="MEDIUM" if (has_ctrl or has_esc) else "HIGH",
                        title=f"Incomplete Risk Governance: {risk.canonical_name}",
                        description=(
                            f"Risk node '{risk.canonical_name}' lacks explicit "
                            f"{' and '.join(missing_parts)} in the authorized Knowledge Graph."
                        ),
                        doc_ids=dids,
                        evidence_chunk_ids=cids,
                        metrics={
                            "has_mitigating_control": 1.0 if has_ctrl else 0.0,
                            "has_escalation_owner": 1.0 if has_esc else 0.0,
                        },
                    )
                )
                seq += 1

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}
        findings.sort(key=lambda f: (severity_order.get(f.severity, 9), f.finding_id))
        high_crit = sum(1 for f in findings if f.severity in ("CRITICAL", "HIGH"))

        return ComplianceAuditReport(
            user_id=user.user_id,
            clearance=user.clearance.name,
            fx_eur_to_all=fx_eur_to_all,
            authorized_doc_count=len(auth_docs),
            total_findings=len(findings),
            high_or_critical_count=high_crit,
            findings=tuple(findings),
        )
