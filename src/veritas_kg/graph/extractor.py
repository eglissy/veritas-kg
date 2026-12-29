"""Bilingual (EN/SQ) ontology-driven Entity & Relation Extractor for Veritas-KG."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Protocol

from veritas_kg.domain.models import (
    Chunk,
    Document,
    Entity,
    EntityType,
    IngestionResult,
    Relation,
    RelationType,
)


@dataclass(frozen=True)
class ExtractionOutput:
    """Entities, chunk-entity provenance links, and typed relations extracted from a document."""

    entities: tuple[Entity, ...]
    chunk_entity_links: tuple[tuple[str, str, str], ...]
    relations: tuple[Relation, ...]


class KnowledgeExtractor(Protocol):
    """Pluggable interface for deterministic or LLM-assisted knowledge graph extraction."""

    def extract(self, ingestion_result: IngestionResult) -> ExtractionOutput:
        """Extract canonical entities, chunk mentions, and provenance-backed relations."""
        ...


@dataclass(frozen=True)
class _LexiconEntry:
    entity_id: str
    canonical_name: str
    entity_type: EntityType
    aliases: tuple[str, ...]


# Bilingual EN/SQ canonical ontology lexicon for Enterprise Finance, Audit & AI Governance
_ONTOLOGY_LEXICON: tuple[_LexiconEntry, ...] = (
    # Roles
    _LexiconEntry(
        entity_id="ROLE::cfo",
        canonical_name="Chief Financial Officer (CFO)",
        entity_type=EntityType.ROLE,
        aliases=(
            "chief financial officer",
            "cfo",
            "drejtori financiar i grupit",
            "drejtorit financiar",
        ),
    ),
    _LexiconEntry(
        entity_id="ROLE::ceo",
        canonical_name="Chief Executive Officer (CEO)",
        entity_type=EntityType.ROLE,
        aliases=("chief executive officer", "ceo"),
    ),
    _LexiconEntry(
        entity_id="ROLE::department_manager",
        canonical_name="Department Manager",
        entity_type=EntityType.ROLE,
        aliases=(
            "department manager",
            "department head",
            "drejtori i departamentit",
            "drejtorit të departamentit",
        ),
    ),
    _LexiconEntry(
        entity_id="ROLE::procurement_manager",
        canonical_name="Procurement Manager",
        entity_type=EntityType.ROLE,
        aliases=(
            "procurement manager",
            "menaxheri i prokurimit",
            "menaxherit të prokurimit",
        ),
    ),
    _LexiconEntry(
        entity_id="ROLE::procurement_director",
        canonical_name="Procurement Director",
        entity_type=EntityType.ROLE,
        aliases=("procurement director",),
    ),
    _LexiconEntry(
        entity_id="ROLE::finance_controller",
        canonical_name="Finance Controller",
        entity_type=EntityType.ROLE,
        aliases=(
            "finance controller",
            "kontrollori financiar",
            "kontrollorit financiar",
        ),
    ),
    _LexiconEntry(
        entity_id="ROLE::treasury_director",
        canonical_name="Treasury Director",
        entity_type=EntityType.ROLE,
        aliases=("treasury director",),
    ),
    _LexiconEntry(
        entity_id="ROLE::treasury_manager",
        canonical_name="Treasury Manager",
        entity_type=EntityType.ROLE,
        aliases=("treasury manager",),
    ),
    _LexiconEntry(
        entity_id="ROLE::treasury_analyst",
        canonical_name="Treasury Analyst",
        entity_type=EntityType.ROLE,
        aliases=("treasury analyst",),
    ),
    _LexiconEntry(
        entity_id="ROLE::chief_audit_executive",
        canonical_name="Chief Audit Executive",
        entity_type=EntityType.ROLE,
        aliases=("chief audit executive",),
    ),
    _LexiconEntry(
        entity_id="ROLE::information_security_officer",
        canonical_name="Information Security Officer",
        entity_type=EntityType.ROLE,
        aliases=("information security officer",),
    ),
    _LexiconEntry(
        entity_id="ROLE::country_manager_albania",
        canonical_name="Country Manager Albania",
        entity_type=EntityType.ROLE,
        aliases=("country manager albania", "drejtori i vendit"),
    ),
    # Departments
    _LexiconEntry(
        entity_id="DEPARTMENT::internal_audit",
        canonical_name="Internal Audit",
        entity_type=EntityType.DEPARTMENT,
        aliases=(
            "internal audit department",
            "internal audit",
            "internal auditors",
            "auditimi i brendshëm",
            "auditimit të brendshëm",
        ),
    ),
    _LexiconEntry(
        entity_id="DEPARTMENT::procurement_operations",
        canonical_name="Procurement Operations",
        entity_type=EntityType.DEPARTMENT,
        aliases=("procurement operations",),
    ),
    _LexiconEntry(
        entity_id="DEPARTMENT::liquidity_risk_desk",
        canonical_name="Liquidity Risk Desk",
        entity_type=EntityType.DEPARTMENT,
        aliases=("liquidity risk desk",),
    ),
    # Committees
    _LexiconEntry(
        entity_id="COMMITTEE::risk_committee",
        canonical_name="Risk Committee",
        entity_type=EntityType.COMMITTEE,
        aliases=("risk committee",),
    ),
    _LexiconEntry(
        entity_id="COMMITTEE::board_executive_committee",
        canonical_name="Board Executive Committee",
        entity_type=EntityType.COMMITTEE,
        aliases=("board executive committee", "executive committee"),
    ),
    _LexiconEntry(
        entity_id="COMMITTEE::board_audit_committee",
        canonical_name="Board Audit Committee",
        entity_type=EntityType.COMMITTEE,
        aliases=("board audit committee", "audit committee"),
    ),
    # Controls
    _LexiconEntry(
        entity_id="CONTROL::dual_authorization",
        canonical_name="Dual Authorization",
        entity_type=EntityType.CONTROL,
        aliases=("dual authorization", "autorizim të dyfishtë", "autorizim i dyfishtë"),
    ),
    _LexiconEntry(
        entity_id="CONTROL::vendor_risk_assessment",
        canonical_name="Vendor Risk Assessment",
        entity_type=EntityType.CONTROL,
        aliases=("vendor risk assessment", "vendor due diligence"),
    ),
    _LexiconEntry(
        entity_id="CONTROL::treasury_dual_sign_swift",
        canonical_name="Treasury Dual-Sign SWIFT Control",
        entity_type=EntityType.CONTROL,
        aliases=(
            "treasury dual-sign swift control",
            "swift dual-sign",
            "procedurës së thesarit",
        ),
    ),
    _LexiconEntry(
        entity_id="CONTROL::segregation_of_duties",
        canonical_name="Segregation of Duties (SoD)",
        entity_type=EntityType.CONTROL,
        aliases=("segregation of duties", "four-eyes", "treasury sod"),
    ),
    _LexiconEntry(
        entity_id="CONTROL::out_of_band_callback",
        canonical_name="Out-of-Band Voice Callback Verification",
        entity_type=EntityType.CONTROL,
        aliases=("out-of-band voice callback verification", "callback verification"),
    ),
    _LexiconEntry(
        entity_id="CONTROL::pre_retrieval_rbac",
        canonical_name="Pre-Retrieval RBAC Filtering",
        entity_type=EntityType.CONTROL,
        aliases=(
            "pre-retrieval rbac",
            "role-based access control",
            "zero-leakage rbac filtering",
            "rbac filtering",
        ),
    ),
    _LexiconEntry(
        entity_id="CONTROL::sanctions_screening",
        canonical_name="Sanctions Screening",
        entity_type=EntityType.CONTROL,
        aliases=("sanctions screening", "sanctions clearance"),
    ),
    _LexiconEntry(
        entity_id="CONTROL::citation_grounding",
        canonical_name="Citation Groundedness Verification",
        entity_type=EntityType.CONTROL,
        aliases=("citation groundedness", "verbatim retrieved citations"),
    ),
    # Systems
    _LexiconEntry(
        entity_id="SYSTEM::enterprise_erp_gateway",
        canonical_name="Enterprise ERP Gateway",
        entity_type=EntityType.SYSTEM,
        aliases=("enterprise erp gateway",),
    ),
    _LexiconEntry(
        entity_id="SYSTEM::payment_screening_engine",
        canonical_name="Payment Screening Engine",
        entity_type=EntityType.SYSTEM,
        aliases=("payment screening engine",),
    ),
    _LexiconEntry(
        entity_id="SYSTEM::audit_store",
        canonical_name="Append-Only Audit Store",
        entity_type=EntityType.SYSTEM,
        aliases=("append-only audit store", "audit store", "ai audit trails"),
    ),
    # Regulations
    _LexiconEntry(
        entity_id="REGULATION::iso_27001",
        canonical_name="ISO 27001",
        entity_type=EntityType.REGULATION,
        aliases=("iso 27001",),
    ),
    _LexiconEntry(
        entity_id="REGULATION::eu_dora",
        canonical_name="EU DORA (Digital Operational Resilience Act)",
        entity_type=EntityType.REGULATION,
        aliases=("digital operational resilience act", "dora"),
    ),
    _LexiconEntry(
        entity_id="REGULATION::ligji_9917_aml",
        canonical_name="Ligji Nr. 9917 (Albanian AML/CFT Law)",
        entity_type=EntityType.REGULATION,
        aliases=("ligji nr. 9917", "ligji 9917"),
    ),
    # Additional Committees / Regulators & Controls / Risks (DORA + AML/KYC)
    _LexiconEntry(
        entity_id="COMMITTEE::fiu_albania",
        canonical_name="FIU Albania (DPPPP)",
        entity_type=EntityType.COMMITTEE,
        aliases=("fiu albania", "dpppp"),
    ),
    _LexiconEntry(
        entity_id="CONTROL::vendor_exit_plan",
        canonical_name="Vendor Exit Plan",
        entity_type=EntityType.CONTROL,
        aliases=("vendor exit plan", "vendor exit strategy"),
    ),
    _LexiconEntry(
        entity_id="CONTROL::enhanced_due_diligence",
        canonical_name="Enhanced Due Diligence (EDD / KYC)",
        entity_type=EntityType.CONTROL,
        aliases=("enhanced due diligence", "kyc", "verifikim të plotë të identitetit"),
    ),
    _LexiconEntry(
        entity_id="RISK::critical_cloud_outage",
        canonical_name="Critical Cloud Outage",
        entity_type=EntityType.RISK,
        aliases=("critical cloud outage", "service interruption"),
    ),
    _LexiconEntry(
        entity_id="RISK::money_laundering_structuring",
        canonical_name="Money Laundering & Transaction Structuring",
        entity_type=EntityType.RISK,
        aliases=("pastrim parash", "strukturim transaksionesh", "transaksionet e dyshimta", "money laundering"),
    ),
    # Risks & Sensitive Initiatives
    _LexiconEntry(
        entity_id="RISK::split_order_circumvention",
        canonical_name="Split-Order Control Circumvention",
        entity_type=EntityType.RISK,
        aliases=(
            "severe control violation",
            "split orders",
            "split-order",
            "ndarje artificiale e faturave",
        ),
    ),
    _LexiconEntry(
        entity_id="RISK::business_email_compromise",
        canonical_name="Business Email Compromise (BEC)",
        entity_type=EntityType.RISK,
        aliases=("business email compromise", "payment diversion", "duplicate invoice attacks"),
    ),
    _LexiconEntry(
        entity_id="RISK::rbac_data_leakage",
        canonical_name="RBAC Data Leakage",
        entity_type=EntityType.RISK,
        aliases=("rbac data leakage", "rbac leakage"),
    ),
    _LexiconEntry(
        entity_id="RISK::unbudgeted_variance",
        canonical_name="Unbudgeted Spend Variance",
        entity_type=EntityType.RISK,
        aliases=("unbudgeted variance", "shpenzim jashtë buxhetit", "shpenzimet jashtë buxhetit"),
    ),
    _LexiconEntry(
        entity_id="RISK::project_meridian",
        canonical_name="Project Meridian (M&A Credit Exposure)",
        entity_type=EntityType.RISK,
        aliases=("project meridian", "adriatic paytech holdings"),
    ),
)

_POLICY_ID_RE = re.compile(r"\b(POL-[A-Z]+-\d{3})\b")
_EUR_AMOUNT_RE = re.compile(r"\bEUR\s+([0-9][0-9,]*(?:\.[0-9]+)?)\b")
_ALL_AMOUNT_RE = re.compile(r"\b([0-9][0-9,]*)\s+ALL\b")
_TIME_SLA_RE = re.compile(
    r"\b(\d+)\s+(hours?|calendar days?|business days?|years?)\b",
    re.IGNORECASE,
)
_RATIO_RE = re.compile(r"\b(\d+(?:\.\d+)?)x\b", re.IGNORECASE)

_APPROVAL_CUE_RE = re.compile(
    r"\b(approv\w*|authoriz\w*|sign-off|countersign\w*|endors\w*|verif\w*|"
    r"mirat\w*|autoriz\w*|verifik\w*)\b",
    re.IGNORECASE,
)
_ESCALATION_CUE_RE = re.compile(
    r"\b(escalat\w*|notif\w*|report\w*|raport\w*|njoft\w*|finding\w*)\b",
    re.IGNORECASE,
)
_SUPERSEDE_CUE_RE = re.compile(r"\b(supersed\w*|zëvendëso\w*)\b", re.IGNORECASE)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")


def _make_relation_id(
    source_id: str,
    rel_type: RelationType,
    target_id: str,
    chunk_id: str,
) -> str:
    payload = f"{source_id}|{rel_type.value}|{target_id}|{chunk_id}"
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
    return f"REL::{digest}"


def _policy_entity_id(policy_code: str) -> str:
    return f"POLICY::{policy_code.strip().lower().replace('-', '_')}"


def _contains_alias(text_lower: str, alias: str) -> bool:
    pattern = rf"(?<!\w){re.escape(alias.lower())}(?!\w)"
    return re.search(pattern, text_lower) is not None


class DeterministicKnowledgeExtractor:
    """Deterministic, auditable EN/SQ entity and relation extractor."""

    def extract(self, ingestion_result: IngestionResult) -> ExtractionOutput:
        doc = ingestion_result.document
        entities_by_id: dict[str, Entity] = {}
        chunk_entity_links: set[tuple[str, str, str]] = set()
        relations_by_id: dict[str, Relation] = {}

        # Always register the governing document policy node
        root_policy = Entity(
            entity_id=_policy_entity_id(doc.doc_id),
            canonical_name=f"{doc.doc_id}: {doc.title}",
            entity_type=EntityType.POLICY,
            aliases=(doc.doc_id, doc.doc_id.lower(), doc.title),
            properties={
                "doc_id": doc.doc_id,
                "language": doc.language,
                "clearance": doc.access_policy.clearance.name,
                "owner_department": doc.owner_department,
            },
        )
        entities_by_id[root_policy.entity_id] = root_policy

        for chunk in ingestion_result.chunks:
            chunk_entities: dict[str, Entity] = {root_policy.entity_id: root_policy}
            chunk_entity_links.add((chunk.chunk_id, root_policy.entity_id, doc.doc_id))

            self._extract_chunk_entities(
                doc=doc,
                chunk=chunk,
                entities_by_id=entities_by_id,
                chunk_entities=chunk_entities,
                chunk_entity_links=chunk_entity_links,
            )
            self._extract_chunk_relations(
                doc=doc,
                chunk=chunk,
                root_policy=root_policy,
                chunk_entities=chunk_entities,
                relations_by_id=relations_by_id,
            )

        return ExtractionOutput(
            entities=tuple(sorted(entities_by_id.values(), key=lambda e: e.entity_id)),
            chunk_entity_links=tuple(sorted(chunk_entity_links)),
            relations=tuple(sorted(relations_by_id.values(), key=lambda r: r.relation_id)),
        )

    def _extract_chunk_entities(
        self,
        *,
        doc: Document,
        chunk: Chunk,
        entities_by_id: dict[str, Entity],
        chunk_entities: dict[str, Entity],
        chunk_entity_links: set[tuple[str, str, str]],
    ) -> None:
        combined = f"{chunk.section_path}\n{chunk.text}"
        combined_lower = combined.lower()

        # 1. Lexicon-based canonical EN/SQ entities
        for entry in _ONTOLOGY_LEXICON:
            matched_alias: str | None = None
            for alias in entry.aliases:
                if _contains_alias(combined_lower, alias):
                    matched_alias = alias
                    break
            if matched_alias is not None:
                entity = entities_by_id.get(entry.entity_id)
                if entity is None:
                    entity = Entity(
                        entity_id=entry.entity_id,
                        canonical_name=entry.canonical_name,
                        entity_type=entry.entity_type,
                        aliases=entry.aliases,
                    )
                    entities_by_id[entry.entity_id] = entity
                chunk_entities[entity.entity_id] = entity
                chunk_entity_links.add((chunk.chunk_id, entity.entity_id, matched_alias))

        # 2. Cross-referenced policy IDs
        for match in _POLICY_ID_RE.finditer(combined):
            code = match.group(1).upper()
            pid = _policy_entity_id(code)
            if pid not in entities_by_id:
                entities_by_id[pid] = Entity(
                    entity_id=pid,
                    canonical_name=code,
                    entity_type=EntityType.POLICY,
                    aliases=(code, code.lower()),
                    properties={"doc_id": code},
                )
            chunk_entities[pid] = entities_by_id[pid]
            chunk_entity_links.add((chunk.chunk_id, pid, code))

        # 3. EUR thresholds
        for match in _EUR_AMOUNT_RE.finditer(combined):
            raw_num = match.group(1)
            numeric = float(raw_num.replace(",", ""))
            normalized_num = int(numeric) if numeric.is_integer() else numeric
            eid = f"THRESHOLD::eur_{str(normalized_num).replace('.', '_')}"
            label = f"EUR {raw_num}"
            if eid not in entities_by_id:
                entities_by_id[eid] = Entity(
                    entity_id=eid,
                    canonical_name=label,
                    entity_type=EntityType.THRESHOLD,
                    aliases=(label, f"€{raw_num}", f"{raw_num} eur"),
                    properties={"currency": "EUR", "amount": normalized_num},
                )
            chunk_entities[eid] = entities_by_id[eid]
            chunk_entity_links.add((chunk.chunk_id, eid, label))

        # 4. ALL (Albanian Lek) thresholds
        for match in _ALL_AMOUNT_RE.finditer(combined):
            raw_num = match.group(1)
            numeric = int(raw_num.replace(",", ""))
            eid = f"THRESHOLD::all_{numeric}"
            label = f"{raw_num} ALL"
            if eid not in entities_by_id:
                entities_by_id[eid] = Entity(
                    entity_id=eid,
                    canonical_name=label,
                    entity_type=EntityType.THRESHOLD,
                    aliases=(label, f"all {raw_num}", f"{raw_num} lekë"),
                    properties={"currency": "ALL", "amount": numeric},
                )
            chunk_entities[eid] = entities_by_id[eid]
            chunk_entity_links.add((chunk.chunk_id, eid, label))

        # 5. Time / SLA retention thresholds
        for match in _TIME_SLA_RE.finditer(combined):
            qty = int(match.group(1))
            unit = match.group(2).lower()
            unit_key = unit.replace(" ", "_")
            eid = f"THRESHOLD::time_{qty}_{unit_key}"
            label = f"{qty} {unit}"
            if eid not in entities_by_id:
                entities_by_id[eid] = Entity(
                    entity_id=eid,
                    canonical_name=label,
                    entity_type=EntityType.THRESHOLD,
                    aliases=(label,),
                    properties={"quantity": qty, "unit": unit},
                )
            chunk_entities[eid] = entities_by_id[eid]
            chunk_entity_links.add((chunk.chunk_id, eid, label))

        # 6. Covenant ratios (e.g. 2.75x)
        for match in _RATIO_RE.finditer(combined):
            val = match.group(1)
            eid = f"THRESHOLD::ratio_{val.replace('.', '_')}x"
            label = f"{val}x"
            if eid not in entities_by_id:
                entities_by_id[eid] = Entity(
                    entity_id=eid,
                    canonical_name=label,
                    entity_type=EntityType.THRESHOLD,
                    aliases=(label,),
                    properties={"ratio": float(val)},
                )
            chunk_entities[eid] = entities_by_id[eid]
            chunk_entity_links.add((chunk.chunk_id, eid, label))

    def _extract_chunk_relations(
        self,
        *,
        doc: Document,
        chunk: Chunk,
        root_policy: Entity,
        chunk_entities: dict[str, Entity],
        relations_by_id: dict[str, Relation],
    ) -> None:
        def add_rel(src: str, rtype: RelationType, dst: str, confidence: float = 1.0) -> None:
            if src == dst:
                return
            rid = _make_relation_id(src, rtype, dst, chunk.chunk_id)
            if rid not in relations_by_id:
                relations_by_id[rid] = Relation(
                    relation_id=rid,
                    source_entity_id=src,
                    target_entity_id=dst,
                    relation_type=rtype,
                    evidence_chunk_id=chunk.chunk_id,
                    doc_id=doc.doc_id,
                    confidence=confidence,
                    properties={"clause_id": chunk.clause_id, "section_path": chunk.section_path},
                )

        # Document-to-chunk structural relations
        for entity in chunk_entities.values():
            if entity.entity_id == root_policy.entity_id:
                continue
            if entity.entity_type == EntityType.CONTROL:
                add_rel(root_policy.entity_id, RelationType.REQUIRES, entity.entity_id, 0.95)
            elif entity.entity_type == EntityType.THRESHOLD:
                add_rel(root_policy.entity_id, RelationType.GOVERNS, entity.entity_id, 0.90)
            elif entity.entity_type == EntityType.REGULATION:
                add_rel(root_policy.entity_id, RelationType.REFERENCES, entity.entity_id, 0.95)

        # Sentence-scoped semantic relations (reduces noisy cross-paragraph edges)
        sentences = [s.strip() for s in _SENTENCE_SPLIT_RE.split(chunk.text) if s.strip()]
        for sentence in sentences:
            sent_lower = sentence.lower()
            sent_entities = [
                ent
                for ent in chunk_entities.values()
                if ent.entity_id != root_policy.entity_id
                and any(_contains_alias(sent_lower, alias) for alias in ent.aliases)
            ]

            by_type: dict[EntityType, list[Entity]] = {}
            for ent in sent_entities:
                by_type.setdefault(ent.entity_type, []).append(ent)

            # Policy cross-references (SUPERSEDES / ESCALATES_TO / REFERENCES)
            for ref_pol in by_type.get(EntityType.POLICY, []):
                if _SUPERSEDE_CUE_RE.search(sentence):
                    add_rel(root_policy.entity_id, RelationType.SUPERSEDES, ref_pol.entity_id, 0.95)
                elif _ESCALATION_CUE_RE.search(sentence):
                    add_rel(root_policy.entity_id, RelationType.ESCALATES_TO, ref_pol.entity_id, 0.90)
                else:
                    add_rel(root_policy.entity_id, RelationType.REFERENCES, ref_pol.entity_id, 0.95)

            # Role/Committee APPROVES Threshold (or Policy)
            approvers = by_type.get(EntityType.ROLE, []) + by_type.get(EntityType.COMMITTEE, [])
            thresholds = by_type.get(EntityType.THRESHOLD, [])
            if approvers and _APPROVAL_CUE_RE.search(sentence):
                for approver in approvers:
                    if thresholds:
                        for thr in thresholds:
                            add_rel(approver.entity_id, RelationType.APPROVES, thr.entity_id, 0.90)
                    else:
                        add_rel(approver.entity_id, RelationType.APPROVES, root_policy.entity_id, 0.85)

            # Control MITIGATES Risk & Control ENFORCED_BY System
            controls = by_type.get(EntityType.CONTROL, [])
            risks = by_type.get(EntityType.RISK, [])
            systems = by_type.get(EntityType.SYSTEM, [])
            for ctrl in controls:
                for risk in risks:
                    add_rel(ctrl.entity_id, RelationType.MITIGATES, risk.entity_id, 0.90)
                for sys_ent in systems:
                    add_rel(ctrl.entity_id, RelationType.ENFORCED_BY, sys_ent.entity_id, 0.90)

            # Risk ESCALATES_TO Department / Committee / Role
            escalation_targets = (
                by_type.get(EntityType.DEPARTMENT, [])
                + by_type.get(EntityType.COMMITTEE, [])
                + by_type.get(EntityType.ROLE, [])
            )
            if risks and escalation_targets and _ESCALATION_CUE_RE.search(sentence):
                for risk in risks:
                    for target in escalation_targets:
                        add_rel(risk.entity_id, RelationType.ESCALATES_TO, target.entity_id, 0.90)
