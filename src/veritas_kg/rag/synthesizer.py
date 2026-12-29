"""Grounded RAG Answer Synthesizers (deterministic local + optional OpenAI-compatible adapter)."""

from __future__ import annotations

import math
import os
import re
import unicodedata
from dataclasses import dataclass
from typing import Protocol

import requests

from veritas_kg.domain.models import RelationType
from veritas_kg.retrieval.hybrid import RetrievalResult, RetrievedChunk

_ALBANIAN_CUES = frozenset(
    {
        "cili", "cila", "cilat", "cilet", "kush", "kur", "ku", "pse", "sa",
        "eshte", "jane", "per", "dhe", "ose", "nga", "sipas", "mbi", "deri",
        "miratim", "miratimi", "miratohet", "miraton", "prokurim", "prokurimit",
        "buxhet", "buxhetit", "shpenzim", "shpenzime", "shpenzimet", "pragjet",
        "pragu", "auditim", "auditimi", "faturat", "faturave", "leke", "shqiperi",
        "thesarit", "raportimit", "ndara", "jashte", "kontrolle",
    }
)
_STOPWORDS = frozenset(
    {
        "what", "which", "who", "when", "where", "why", "how", "does", "are", "is",
        "the", "and", "for", "with", "that", "this", "from", "about", "into", "under",
        "can", "will", "should", "must", "any", "all", "our", "your", "their", "have",
        "tell", "give", "show", "explain", "policy", "rule", "rules", "limit", "limits",
        "cili", "cila", "cilat", "cilet", "kush", "kur", "ku", "pse", "sa", "si",
        "eshte", "jane", "per", "dhe", "ose", "nga", "sipas", "mbi", "deri", "ne",
        "te", "me", "se", "nuk", "nje", "kjo", "kete", "politik", "politika",
    }
)
_TOKEN_RE = re.compile(r"[0-9a-zA-ZÀ-ÖØ-öø-ÿ_-]{2,}")
_POLICY_CODE_RE = re.compile(r"\b(POL-[A-Z]+-\d{3})\b", re.IGNORECASE)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")


def _strip_accents(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch))


def _tokenize(text: str) -> set[str]:
    norm = _strip_accents(text).lower()
    return {t.strip("-_") for t in _TOKEN_RE.findall(norm) if len(t.strip("-_")) >= 2}


def detect_language(query: str, fallback: str = "en") -> str:
    """Detect whether a user query is Albanian ('sq') or English ('en')."""
    if any(ch in query.lower() for ch in ("ë", "ç")):
        return "sq"
    tokens = _tokenize(query)
    sq_hits = len(tokens & _ALBANIAN_CUES)
    if sq_hits >= 2:
        return "sq"
    return fallback if fallback in ("en", "sq") else "en"


@dataclass(frozen=True)
class Citation:
    """Verbatim source citation linked to an authorized chunk."""

    chunk_id: str
    doc_id: str
    clause_id: str | None
    section_path: str
    excerpt: str
    rrf_score: float


@dataclass(frozen=True)
class PolicyAlert:
    """Graph-derived compliance notice (e.g. SUPERSEDES or CONFLICTS_WITH)."""

    alert_type: str
    source_entity_id: str
    target_entity_id: str
    evidence_chunk_id: str
    message: str


@dataclass(frozen=True)
class DraftAnswer:
    """Synthesized answer prior to final verification and audit logging."""

    answer_text: str
    language: str
    abstained: bool
    abstain_reason: str | None
    citations: tuple[Citation, ...]
    provider_name: str


class AnswerSynthesizer(Protocol):
    """Pluggable interface for grounded answer generation (local deterministic or LLM)."""

    @property
    def name(self) -> str:
        ...

    def synthesize(
        self,
        *,
        query: str,
        language: str,
        retrieval: RetrievalResult,
        policy_alerts: tuple[PolicyAlert, ...],
    ) -> DraftAnswer:
        ...


def detect_policy_alerts(retrieval: RetrievalResult) -> tuple[PolicyAlert, ...]:
    """Identify authorized SUPERSEDES or CONFLICTS_WITH relations backed by retrieved chunks."""
    retrieved_ids = {hit.chunk.chunk_id for hit in retrieval.hits}
    alerts: list[PolicyAlert] = []
    seen: set[tuple[str, str, str]] = set()
    for rel in retrieval.traversed_relations:
        if rel.evidence_chunk_id not in retrieved_ids:
            continue
        if rel.relation_type in (RelationType.SUPERSEDES, RelationType.CONFLICTS_WITH):
            key = (rel.relation_type.value, rel.source_entity_id, rel.target_entity_id)
            if key in seen:
                continue
            seen.add(key)
            src_label = rel.source_entity_id.replace("POLICY::", "").upper().replace("_", "-")
            dst_label = rel.target_entity_id.replace("POLICY::", "").upper().replace("_", "-")
            alerts.append(
                PolicyAlert(
                    alert_type=rel.relation_type.value,
                    source_entity_id=rel.source_entity_id,
                    target_entity_id=rel.target_entity_id,
                    evidence_chunk_id=rel.evidence_chunk_id,
                    message=(
                        f"{src_label} {rel.relation_type.value} {dst_label} "
                        f"[{rel.evidence_chunk_id}]"
                    ),
                )
            )
    return tuple(alerts)


def _abstain_message(language: str) -> str:
    if language == "sq":
        return (
            "Nuk u gjetën prova të autorizuara të mjaftueshme në dokumentet e politikave "
            "që janë të aksesueshme për rolin tuaj për t'iu përgjigjur kësaj pyetjeje."
        )
    return (
        "No sufficient authorized evidence was found in your accessible policy corpus "
        "to answer this question reliably."
    )


class DeterministicGroundedSynthesizer:
    """Zero-hallucination, sentence-extractive grounded synthesizer with strict abstention.

    Never fabricates thresholds, never leaks unauthorized policy existence, and attaches
    exact `[doc_id::cXXX | CL-...]` citations to every extracted evidence statement.
    """

    def __init__(self, *, max_evidence_points: int = 4) -> None:
        self.max_evidence_points = max_evidence_points

    @property
    def name(self) -> str:
        return "deterministic-grounded-extractive-v1"

    def synthesize(
        self,
        *,
        query: str,
        language: str,
        retrieval: RetrievalResult,
        policy_alerts: tuple[PolicyAlert, ...],
    ) -> DraftAnswer:
        abstain_reason = self._check_evidence_sufficiency(query, retrieval)
        if abstain_reason is not None:
            return DraftAnswer(
                answer_text=_abstain_message(language),
                language=language,
                abstained=True,
                abstain_reason=abstain_reason,
                citations=(),
                provider_name=self.name,
            )

        orig_terms = _tokenize(query) - _STOPWORDS
        exp_terms = _tokenize(retrieval.expanded_query) - _STOPWORDS
        queried_policies = {m.group(1).upper() for m in _POLICY_CODE_RE.finditer(query)}
        seed_aliases = {
            _strip_accents(alias).lower()
            for ent in retrieval.seed_entities
            for alias in (ent.canonical_name, *ent.aliases)
        }

        scored_sentences: list[tuple[float, RetrievedChunk, str]] = []
        for rank_idx, hit in enumerate(retrieval.hits):
            raw_sentences = [
                s.strip()
                for s in _SENTENCE_SPLIT_RE.split(hit.chunk.text)
                if len(s.strip()) >= 20
            ]
            explicit_doc_bonus = 2.0 if hit.chunk.doc_id.upper() in queried_policies else 0.0
            for sent in raw_sentences:
                clean_sent = re.sub(r"^\s*[-*•]\s*", "", sent).strip()
                clean_sent = clean_sent.replace("**", "")
                sent_tokens = _tokenize(clean_sent)
                sent_norm = _strip_accents(clean_sent).lower()

                orig_overlap = len(orig_terms & sent_tokens)
                exp_overlap = len((exp_terms - orig_terms) & sent_tokens)
                entity_hits = sum(1 for alias in seed_aliases if len(alias) >= 3 and alias in sent_norm)
                has_quant = 1.0 if re.search(r"\b(eur|all|\d+%|\d+\s+(?:hours?|days?|years?)|\d+\.\d+x)\b", sent_norm) else 0.0

                score = (
                    2.5 * orig_overlap
                    + 1.5 * exp_overlap
                    + 1.5 * min(entity_hits, 3)
                    + 0.4 * has_quant
                    + explicit_doc_bonus
                    + (1.2 / (1 + rank_idx))
                )
                scored_sentences.append((score, hit, clean_sent))

        scored_sentences.sort(key=lambda item: (-item[0], item[1].chunk.chunk_id))

        # Select top sentences while keeping multi-document diversity for multi-hop queries
        selected: list[tuple[RetrievedChunk, str]] = []
        seen_texts: set[str] = set()
        per_chunk_count: dict[str, int] = {}

        for _, hit, sent in scored_sentences:
            if sent in seen_texts:
                continue
            if per_chunk_count.get(hit.chunk.chunk_id, 0) >= 2:
                continue
            seen_texts.add(sent)
            per_chunk_count[hit.chunk.chunk_id] = per_chunk_count.get(hit.chunk.chunk_id, 0) + 1
            selected.append((hit, sent))
            if len(selected) >= self.max_evidence_points:
                break

        if not selected:
            return DraftAnswer(
                answer_text=_abstain_message(language),
                language=language,
                abstained=True,
                abstain_reason="no_extractable_sentences",
                citations=(),
                provider_name=self.name,
            )

        header = (
            "Përgjigje e verifikuar sipas politikave të autorizuara:"
            if language == "sq"
            else "Verified answer grounded in authorized enterprise policies:"
        )
        lines: list[str] = [header]
        citations_by_id: dict[str, Citation] = {}

        for hit, sent in selected:
            clause_suffix = f" | {hit.chunk.clause_id}" if hit.chunk.clause_id else ""
            tag = f"[{hit.chunk.chunk_id}{clause_suffix}]"
            lines.append(f"- {sent} {tag}")
            if hit.chunk.chunk_id not in citations_by_id:
                citations_by_id[hit.chunk.chunk_id] = Citation(
                    chunk_id=hit.chunk.chunk_id,
                    doc_id=hit.chunk.doc_id,
                    clause_id=hit.chunk.clause_id,
                    section_path=hit.chunk.section_path,
                    excerpt=sent,
                    rrf_score=hit.rrf_score,
                )

        if policy_alerts:
            alert_header = (
                "Sinjalizime nga Grafi i Njohurive (Override/Konflikt):"
                if language == "sq"
                else "Knowledge Graph Governance Alerts:"
            )
            lines.append("")
            lines.append(alert_header)
            for alert in policy_alerts:
                lines.append(f"- {alert.message}")

        return DraftAnswer(
            answer_text="\n".join(lines),
            language=language,
            abstained=False,
            abstain_reason=None,
            citations=tuple(citations_by_id.values()),
            provider_name=self.name,
        )

    @staticmethod
    def _check_evidence_sufficiency(query: str, retrieval: RetrievalResult) -> str | None:
        """Fail-closed sufficiency gate preventing hallucination or RBAC oracle leakage."""
        if not retrieval.hits:
            return "no_authorized_hits"

        # 1. Every explicitly queried policy ID MUST be present among authorized retrieved documents
        # (prevents answering about a CONFIDENTIAL/RESTRICTED policy merely mentioned in a footnote).
        queried_policies = {m.group(1).upper() for m in _POLICY_CODE_RE.finditer(query)}
        if queried_policies:
            retrieved_policies = {hit.chunk.doc_id.upper() for hit in retrieval.hits}
            if not queried_policies.issubset(retrieved_policies):
                return "referenced_policy_unavailable"

        # 2. Check lexical coverage of distinctive query terms across retrieved authorized chunks
        distinctive_orig = {
            tok for tok in (_tokenize(query) - _STOPWORDS) if len(tok) >= 3
        }
        distinctive_exp = {
            tok for tok in (_tokenize(retrieval.expanded_query) - _STOPWORDS) if len(tok) >= 3
        }

        combined_top_tokens: set[str] = set()
        for hit in retrieval.hits[:3]:
            combined_top_tokens |= _tokenize(
                f"{hit.chunk.doc_id} {hit.chunk.section_path} {hit.chunk.text}"
            )

        orig_matches = distinctive_orig & combined_top_tokens
        exp_matches = distinctive_exp & combined_top_tokens
        top_dense = max((hit.dense_score for hit in retrieval.hits[:3]), default=0.0)

        if distinctive_orig:
            orig_ratio = len(orig_matches) / len(distinctive_orig)
            # Require either direct original term match OR cross-lingual expanded match + strong semantic/graph signal
            min_required = max(1, math.ceil(0.30 * len(distinctive_orig)))
            if len(orig_matches) < min_required:
                has_cross_lingual_bridge = (
                    len(exp_matches) >= 2
                    and (top_dense >= 0.28 or len(retrieval.seed_entities) >= 1)
                )
                if not has_cross_lingual_bridge:
                    return f"insufficient_evidence_overlap(orig={len(orig_matches)}/{len(distinctive_orig)})"
            if orig_ratio < 0.25 and top_dense < 0.25 and not retrieval.seed_entities:
                return "weak_semantic_and_lexical_grounding"

        return None


class OpenAICompatibleSynthesizer:
    """Optional LLM synthesizer adapter for OpenAI, Gemini OpenAI-compat, or local Ollama.

    All outputs remain strictly audited by `ClaimVerifier` inside `VeritasEngine`.
    """

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float = 25.0,
    ) -> None:
        self.api_key = api_key or os.getenv("OPENAI_API_KEY", "")
        self.base_url = (base_url or os.getenv("VERITAS_LLM_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
        self.model = model or os.getenv("VERITAS_LLM_MODEL", "gpt-4o-mini")
        self.timeout_seconds = timeout_seconds
        self._fallback = DeterministicGroundedSynthesizer()

    @property
    def name(self) -> str:
        return f"openai-compatible:{self.model}"

    def synthesize(
        self,
        *,
        query: str,
        language: str,
        retrieval: RetrievalResult,
        policy_alerts: tuple[PolicyAlert, ...],
    ) -> DraftAnswer:
        abstain_reason = DeterministicGroundedSynthesizer._check_evidence_sufficiency(query, retrieval)
        if abstain_reason is not None:
            return DraftAnswer(
                answer_text=_abstain_message(language),
                language=language,
                abstained=True,
                abstain_reason=abstain_reason,
                citations=(),
                provider_name=self.name,
            )

        if not self.api_key:
            return self._fallback.synthesize(
                query=query,
                language=language,
                retrieval=retrieval,
                policy_alerts=policy_alerts,
            )

        context_blocks = []
        citations: list[Citation] = []
        for hit in retrieval.hits:
            c = hit.chunk
            clause_suffix = f" | {c.clause_id}" if c.clause_id else ""
            context_blocks.append(f"[{c.chunk_id}{clause_suffix}] ({c.section_path})\n{c.text}")
            citations.append(
                Citation(
                    chunk_id=c.chunk_id,
                    doc_id=c.doc_id,
                    clause_id=c.clause_id,
                    section_path=c.section_path,
                    excerpt=c.text[:220],
                    rrf_score=hit.rrf_score,
                )
            )

        lang_label = "Albanian (Shqip)" if language == "sq" else "English"
        system_prompt = (
            "You are Veritas-KG, an enterprise compliance & financial audit assistant. "
            f"Respond concisely in {lang_label} using ONLY the provided authorized chunks. "
            "Every factual bullet MUST end with an inline citation tag exactly like [POL-FIN-001::c001]. "
            "Never invent numbers, thresholds, or policies not present verbatim in the context."
        )
        user_prompt = f"Question: {query}\n\nAuthorized Context:\n" + "\n\n".join(context_blocks)

        resp = requests.post(
            f"{self.base_url}/chat/completions",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": self.model,
                "temperature": 0.0,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            },
            timeout=self.timeout_seconds,
        )
        resp.raise_for_status()
        content = str(resp.json()["choices"][0]["message"]["content"]).strip()

        return DraftAnswer(
            answer_text=content,
            language=language,
            abstained=False,
            abstain_reason=None,
            citations=tuple(citations),
            provider_name=self.name,
        )
