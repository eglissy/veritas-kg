"""Hybrid Retrieval Engine combining BM25, Dense Semantic Vectors, and KG Multi-Hop via RRF."""

from __future__ import annotations

import time
from dataclasses import dataclass

import numpy as np

from veritas_kg.domain.models import Chunk, Entity, Relation, UserContext
from veritas_kg.graph.engine import KnowledgeGraphEngine
from veritas_kg.retrieval.embeddings import (
    BilingualQueryExpander,
    EmbeddingProvider,
    LocalHybridSemanticEmbedder,
)
from veritas_kg.security.rbac import RBACPolicyEngine
from veritas_kg.storage.sqlite_store import SQLiteKnowledgeStore


@dataclass(frozen=True)
class HybridRetrievalConfig:
    """Tunable parameters for Hybrid Retrieval and Reciprocal Rank Fusion (RRF)."""

    rrf_k: int = 60
    weight_bm25: float = 1.0
    weight_dense: float = 1.0
    weight_graph: float = 0.85
    graph_max_hops: int = 2
    candidate_pool_k: int = 12
    top_k: int = 5
    min_dense_score: float = 0.05


@dataclass(frozen=True)
class RetrievedChunk:
    """Ranked retrieval hit with full per-channel explainability metadata."""

    chunk: Chunk
    rrf_score: float
    bm25_rank: int | None
    bm25_score: float
    dense_rank: int | None
    dense_score: float
    graph_rank: int | None
    graph_score: float
    matched_entities: tuple[str, ...]
    channels: tuple[str, ...]


@dataclass(frozen=True)
class RetrievalResult:
    """Complete explainable output of a Hybrid Graph + RAG retrieval request."""

    query: str
    expanded_query: str
    user_id: str
    authorized_doc_count: int
    seed_entities: tuple[Entity, ...]
    traversed_relations: tuple[Relation, ...]
    hits: tuple[RetrievedChunk, ...]
    latency_ms: float


class HybridRetriever:
    """RBAC-trimmed Hybrid Retriever (BM25 + Dense Semantic + KG Multi-Hop + RRF).

    Security guarantee:
    Every retrieval channel (SQLite FTS5 BM25, scoped dense vector index, and
    Knowledge Graph BFS traversal) executes strictly over RBAC-authorized documents
    and chunks for `user`, followed by a defense-in-depth post-fusion RBAC invariant check.
    """

    def __init__(
        self,
        store: SQLiteKnowledgeStore,
        graph: KnowledgeGraphEngine,
        rbac: RBACPolicyEngine,
        *,
        config: HybridRetrievalConfig | None = None,
        expander: BilingualQueryExpander | None = None,
        embedder_factory: type[LocalHybridSemanticEmbedder] = LocalHybridSemanticEmbedder,
    ) -> None:
        self.store = store
        self.graph = graph
        self.rbac = rbac
        self.config = config or HybridRetrievalConfig()
        self.expander = expander or BilingualQueryExpander()
        self._embedder_factory = embedder_factory
        # Scoped dense index cache keyed by exact authorized chunk fingerprint:
        # prevents unauthorized documents from influencing IDF/SVD statistics.
        self._dense_cache: dict[
            tuple[tuple[str, str], ...],
            tuple[EmbeddingProvider, list[str], np.ndarray],
        ] = {}

    def clear_cache(self) -> None:
        """Clear cached scoped vector indices."""
        self._dense_cache.clear()

    def retrieve(
        self,
        user: UserContext,
        query: str,
        *,
        top_k: int | None = None,
        as_of_date: str | None = None,
    ) -> RetrievalResult:
        """Execute hybrid retrieval with pre-retrieval RBAC & optional temporal trimming."""
        t0 = time.perf_counter()
        resolved_top_k = top_k if top_k is not None else self.config.top_k
        expanded_query = self.expander.expand(query)

        auth_docs = self.store.get_authorized_documents(user, self.rbac, as_of_date=as_of_date)
        auth_chunks = self.store.get_authorized_chunks(user, self.rbac, as_of_date=as_of_date)
        chunks_by_id = {c.chunk_id: c for c in auth_chunks}

        if not auth_chunks or not query.strip() or resolved_top_k <= 0:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return RetrievalResult(
                query=query,
                expanded_query=expanded_query,
                user_id=user.user_id,
                authorized_doc_count=len(auth_docs),
                seed_entities=(),
                traversed_relations=(),
                hits=(),
                latency_ms=round(elapsed, 2),
            )

        pool_k = max(self.config.candidate_pool_k, resolved_top_k)

        # Channel 1: Pre-filtered SQLite FTS5 BM25 (original query primary + gentle expansion boost)
        bm25_hits = self._search_bm25(
            user, query, expanded_query, top_k=pool_k, as_of_date=as_of_date
        )

        # Channel 2: Scoped Dense Semantic Vector Search (original 0.75 + expanded 0.25)
        dense_hits = self._search_dense(auth_chunks, query, expanded_query, top_k=pool_k)

        # Channel 3: Knowledge Graph Multi-Hop Candidate Expansion (strictly authorized subgraph)
        seed_entities, traversed_relations, graph_hits, chunk_entity_map = self._search_graph(
            user,
            query,
            expanded_query,
            top_k=pool_k,
            as_of_date=as_of_date,
        )

        # Reciprocal Rank Fusion (RRF)
        fused = self._fuse_rrf(
            chunks_by_id=chunks_by_id,
            bm25_hits=bm25_hits,
            dense_hits=dense_hits,
            graph_hits=graph_hits,
            chunk_entity_map=chunk_entity_map,
            top_k=resolved_top_k,
        )

        # Defense-in-depth invariant: every returned chunk MUST pass RBAC
        verified_hits: list[RetrievedChunk] = []
        for hit in fused:
            if not self.rbac.can_access_chunk(user, hit.chunk).allowed:
                raise PermissionError(
                    f"RBAC invariant violation: unauthorized chunk {hit.chunk.chunk_id} "
                    f"reached output for user {user.user_id}"
                )
            verified_hits.append(hit)

        elapsed = (time.perf_counter() - t0) * 1000.0
        return RetrievalResult(
            query=query,
            expanded_query=expanded_query,
            user_id=user.user_id,
            authorized_doc_count=len(auth_docs),
            seed_entities=tuple(seed_entities),
            traversed_relations=tuple(traversed_relations),
            hits=tuple(verified_hits),
            latency_ms=round(elapsed, 2),
        )

    def _search_bm25(
        self,
        user: UserContext,
        original_query: str,
        expanded_query: str,
        *,
        top_k: int,
        as_of_date: str | None = None,
    ) -> list[tuple[str, float]]:
        primary = self.store.search_bm25_authorized(
            user,
            self.rbac,
            original_query,
            top_k=top_k,
            as_of_date=as_of_date,
        )
        if expanded_query == original_query:
            return primary

        added_terms = expanded_query[len(original_query) :].strip()
        if not added_terms:
            return primary

        secondary = self.store.search_bm25_authorized(
            user,
            self.rbac,
            added_terms,
            top_k=top_k,
            as_of_date=as_of_date,
        )
        blended: dict[str, float] = {cid: score for cid, score in primary}
        for cid, score in secondary:
            blended[cid] = blended.get(cid, 0.0) + 0.30 * score

        ranked = sorted(blended.items(), key=lambda item: (-item[1], item[0]))[:top_k]
        return [(cid, round(score, 6)) for cid, score in ranked]

    def _search_dense(
        self,
        auth_chunks: list[Chunk],
        original_query: str,
        expanded_query: str,
        *,
        top_k: int,
    ) -> list[tuple[str, float]]:
        fingerprint = tuple((c.chunk_id, c.content_hash) for c in auth_chunks)
        cached = self._dense_cache.get(fingerprint)
        if cached is None:
            embedder = self._embedder_factory()
            texts = [
                f"{c.doc_id} {c.section_path}\n{c.clause_id or ''}\n{c.text}"
                for c in auth_chunks
            ]
            doc_matrix = embedder.fit_transform(texts)
            chunk_ids = [c.chunk_id for c in auth_chunks]
            self._dense_cache[fingerprint] = (embedder, chunk_ids, doc_matrix)
        else:
            embedder, chunk_ids, doc_matrix = cached

        q_orig = embedder.embed_query(original_query)
        if expanded_query != original_query:
            q_exp = embedder.embed_query(expanded_query)
            q_vec = 0.75 * q_orig + 0.25 * q_exp
            norm = float(np.linalg.norm(q_vec))
            if norm > 0.0:
                q_vec = q_vec / norm
        else:
            q_vec = q_orig

        if float(np.linalg.norm(q_vec)) == 0.0:
            return []

        sims = doc_matrix @ q_vec
        ranked_indices = np.argsort(-sims)

        results: list[tuple[str, float]] = []
        for idx in ranked_indices:
            score = float(sims[int(idx)])
            if score < self.config.min_dense_score:
                break
            results.append((chunk_ids[int(idx)], round(score, 6)))
            if len(results) >= top_k:
                break
        return results

    def _search_graph(
        self,
        user: UserContext,
        original_query: str,
        expanded_query: str,
        *,
        top_k: int,
        as_of_date: str | None = None,
    ) -> tuple[list[Entity], list[Relation], list[tuple[str, float]], dict[str, set[str]]]:
        seed_entities = self.graph.resolve_entities_in_text(
            user, original_query, as_of_date=as_of_date
        )
        if not seed_entities and expanded_query != original_query:
            seed_entities = self.graph.resolve_entities_in_text(
                user, expanded_query, as_of_date=as_of_date
            )
        if not seed_entities:
            return [], [], [], {}

        subgraph = self.graph.get_k_hop_neighborhood(
            user,
            [e.entity_id for e in seed_entities],
            max_hops=self.config.graph_max_hops,
            as_of_date=as_of_date,
        )
        if not subgraph.entities:
            return seed_entities, [], [], {}

        entity_chunk_map = self.store.get_chunk_ids_for_entities(
            user,
            self.rbac,
            [e.entity_id for e in subgraph.entities],
            as_of_date=as_of_date,
        )

        chunk_scores: dict[str, float] = {}
        chunk_entities: dict[str, set[str]] = {}

        seed_policy_docs = {
            str(ent.properties["doc_id"]).upper()
            for ent in seed_entities
            if ent.properties.get("doc_id")
        }

        for ent in subgraph.entities:
            hop_dist = subgraph.distances.get(ent.entity_id, self.config.graph_max_hops)
            weight = 1.0 / (1.0 + hop_dist)
            for cid in entity_chunk_map.get(ent.entity_id, ()):
                chunk_scores[cid] = chunk_scores.get(cid, 0.0) + weight
                chunk_entities.setdefault(cid, set()).add(ent.entity_id)

        # Primary-policy boost when the query explicitly names a governing policy ID
        for cid in list(chunk_scores.keys()):
            if cid.split("::", 1)[0].upper() in seed_policy_docs:
                chunk_scores[cid] += 0.50

        # Bonus for chunks directly evidencing traversed relations
        for rel in subgraph.relations:
            cid = rel.evidence_chunk_id
            chunk_scores[cid] = chunk_scores.get(cid, 0.0) + 0.35

        ranked = sorted(chunk_scores.items(), key=lambda item: (-item[1], item[0]))[:top_k]
        ranked_rounded = [(cid, round(score, 6)) for cid, score in ranked]
        return seed_entities, list(subgraph.relations), ranked_rounded, chunk_entities

    def _fuse_rrf(
        self,
        *,
        chunks_by_id: dict[str, Chunk],
        bm25_hits: list[tuple[str, float]],
        dense_hits: list[tuple[str, float]],
        graph_hits: list[tuple[str, float]],
        chunk_entity_map: dict[str, set[str]],
        top_k: int,
    ) -> list[RetrievedChunk]:
        k = self.config.rrf_k

        bm25_map = {cid: (rank, score) for rank, (cid, score) in enumerate(bm25_hits, start=1)}
        dense_map = {cid: (rank, score) for rank, (cid, score) in enumerate(dense_hits, start=1)}
        graph_map = {cid: (rank, score) for rank, (cid, score) in enumerate(graph_hits, start=1)}

        candidate_ids = (set(bm25_map) | set(dense_map) | set(graph_map)) & set(chunks_by_id)
        fused_hits: list[RetrievedChunk] = []

        for cid in candidate_ids:
            rrf = 0.0
            channels: list[str] = []

            bm25_rank: int | None = None
            bm25_score = 0.0
            if cid in bm25_map:
                bm25_rank, bm25_score = bm25_map[cid]
                rrf += self.config.weight_bm25 / (k + bm25_rank)
                channels.append("bm25")

            dense_rank: int | None = None
            dense_score = 0.0
            if cid in dense_map:
                dense_rank, dense_score = dense_map[cid]
                rrf += self.config.weight_dense / (k + dense_rank)
                channels.append("dense")

            graph_rank: int | None = None
            graph_score = 0.0
            if cid in graph_map:
                graph_rank, graph_score = graph_map[cid]
                rrf += self.config.weight_graph / (k + graph_rank)
                channels.append("graph")

            fused_hits.append(
                RetrievedChunk(
                    chunk=chunks_by_id[cid],
                    rrf_score=round(rrf, 6),
                    bm25_rank=bm25_rank,
                    bm25_score=bm25_score,
                    dense_rank=dense_rank,
                    dense_score=dense_score,
                    graph_rank=graph_rank,
                    graph_score=graph_score,
                    matched_entities=tuple(sorted(chunk_entity_map.get(cid, set()))),
                    channels=tuple(channels),
                )
            )

        fused_hits.sort(
            key=lambda h: (
                -h.rrf_score,
                -len(h.channels),
                -h.dense_score,
                h.chunk.chunk_id,
            )
        )
        return fused_hits[:top_k]
