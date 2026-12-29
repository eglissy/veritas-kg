"""Multi-Hop Query Decomposition Planner with Cross-Entity Bridge Paths and MMR Diversity Reranking."""

from __future__ import annotations

import re
from dataclasses import dataclass

from veritas_kg.domain.models import Entity, UserContext
from veritas_kg.graph.engine import GraphPath, KnowledgeGraphEngine
from veritas_kg.retrieval.hybrid import HybridRetriever, RetrievedChunk

_CLAUSE_SPLIT_RE = re.compile(
    r"\s*(?:;|\band\s+(?:explain|compare|describe|show|how|what)\b|"
    r"\bdhe\s+(?:shpjego|krahaso|si|cila|cilat|kush)\b)\s*",
    re.IGNORECASE,
)
_WORD_RE = re.compile(r"[0-9a-zA-ZÀ-ÖØ-öø-ÿ]{3,}")


@dataclass(frozen=True)
class PlannedSubQuery:
    """Single decomposed sub-query step inside a multi-hop retrieval plan."""

    sub_query: str
    seed_entity_ids: tuple[str, ...]
    top_chunk_ids: tuple[str, ...]


@dataclass(frozen=True)
class QueryPlanResult:
    """Explainable multi-hop decomposition, entity bridges, and MMR-reranked chunks."""

    original_query: str
    decomposed: bool
    sub_queries: tuple[PlannedSubQuery, ...]
    bridge_paths: tuple[GraphPath, ...]
    mmr_lambda: float
    reranked_hits: tuple[RetrievedChunk, ...]


def _jaccard_tokens(text_a: str, text_b: str) -> float:
    set_a = {t.lower() for t in _WORD_RE.findall(text_a)}
    set_b = {t.lower() for t in _WORD_RE.findall(text_b)}
    if not set_a or not set_b:
        return 0.0
    return len(set_a & set_b) / len(set_a | set_b)


class MultiHopQueryPlanner:
    """Decomposes compound compliance questions, finds KG bridge paths, and reranks via MMR."""

    def __init__(
        self,
        retriever: HybridRetriever,
        graph: KnowledgeGraphEngine,
        *,
        mmr_lambda: float = 0.72,
    ) -> None:
        self.retriever = retriever
        self.graph = graph
        self.mmr_lambda = mmr_lambda

    @staticmethod
    def decompose(query: str) -> list[str]:
        """Split a compound multi-hop query into focused sub-queries when applicable."""
        parts = [p.strip(" ?.,;") for p in _CLAUSE_SPLIT_RE.split(query) if len(p.strip()) >= 12]
        if len(parts) <= 1:
            return [query.strip()]
        return parts[:3]

    def plan_and_retrieve(
        self,
        user: UserContext,
        query: str,
        *,
        top_k: int = 5,
        as_of_date: str | None = None,
    ) -> QueryPlanResult:
        """Execute decomposed RBAC retrieval + entity bridge pathfinding + MMR reranking."""
        sub_query_texts = self.decompose(query)
        decomposed = len(sub_query_texts) > 1

        # Always also include the full query for holistic semantic context
        execution_queries = [query] + (sub_query_texts if decomposed else [])
        sub_plans: list[PlannedSubQuery] = []
        candidates_by_id: dict[str, RetrievedChunk] = {}
        seed_groups: list[list[Entity]] = []

        for idx, sq in enumerate(execution_queries):
            res = self.retriever.retrieve(
                user, sq, top_k=max(top_k, 6), as_of_date=as_of_date
            )
            if idx == 0 and not decomposed:
                sub_plans.append(
                    PlannedSubQuery(
                        sub_query=sq,
                        seed_entity_ids=tuple(e.entity_id for e in res.seed_entities),
                        top_chunk_ids=tuple(h.chunk.chunk_id for h in res.hits[:3]),
                    )
                )
            elif idx > 0:
                sub_plans.append(
                    PlannedSubQuery(
                        sub_query=sq,
                        seed_entity_ids=tuple(e.entity_id for e in res.seed_entities),
                        top_chunk_ids=tuple(h.chunk.chunk_id for h in res.hits[:3]),
                    )
                )
                if res.seed_entities:
                    seed_groups.append(list(res.seed_entities))

            for hit in res.hits:
                prev = candidates_by_id.get(hit.chunk.chunk_id)
                if prev is None or hit.rrf_score > prev.rrf_score:
                    candidates_by_id[hit.chunk.chunk_id] = hit

        # Compute cross-subquery bridge paths in the authorized Knowledge Graph
        bridge_paths: list[GraphPath] = []
        if len(seed_groups) >= 2:
            seen_pairs: set[tuple[str, str]] = set()
            for e1 in seed_groups[0][:3]:
                for e2 in seed_groups[1][:3]:
                    if e1.entity_id == e2.entity_id:
                        continue
                    pair = tuple(sorted((e1.entity_id, e2.entity_id)))
                    if pair in seen_pairs:
                        continue
                    seen_pairs.add(pair)
                    path = self.graph.find_shortest_path(
                        user,
                        e1.entity_id,
                        e2.entity_id,
                        max_hops=4,
                        as_of_date=as_of_date,
                    )
                    if path is not None and path.length >= 1:
                        bridge_paths.append(path)
                        if len(bridge_paths) >= 3:
                            break
                if len(bridge_paths) >= 3:
                    break

        reranked = self._mmr_rerank(list(candidates_by_id.values()), top_k=top_k)

        return QueryPlanResult(
            original_query=query,
            decomposed=decomposed,
            sub_queries=tuple(sub_plans),
            bridge_paths=tuple(bridge_paths),
            mmr_lambda=self.mmr_lambda,
            reranked_hits=tuple(reranked),
        )

    def _mmr_rerank(
        self,
        candidates: list[RetrievedChunk],
        *,
        top_k: int,
    ) -> list[RetrievedChunk]:
        """Maximal Marginal Relevance reranking balancing RRF relevance and chunk diversity."""
        if len(candidates) <= 1 or top_k <= 0:
            return candidates[:top_k]

        max_rrf = max(c.rrf_score for c in candidates) or 1.0
        remaining = sorted(candidates, key=lambda h: (-h.rrf_score, h.chunk.chunk_id))
        selected: list[RetrievedChunk] = [remaining.pop(0)]

        while remaining and len(selected) < top_k:
            best_idx = 0
            best_mmr = -1e9
            for idx, cand in enumerate(remaining):
                rel = cand.rrf_score / max_rrf
                max_sim = max(
                    _jaccard_tokens(cand.chunk.text, sel.chunk.text)
                    + (0.15 if cand.chunk.doc_id == sel.chunk.doc_id else 0.0)
                    for sel in selected
                )
                mmr_score = self.mmr_lambda * rel - (1.0 - self.mmr_lambda) * min(max_sim, 1.0)
                if mmr_score > best_mmr:
                    best_mmr = mmr_score
                    best_idx = idx
            selected.append(remaining.pop(best_idx))

        return selected
