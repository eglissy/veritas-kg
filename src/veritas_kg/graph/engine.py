"""RBAC-aware Knowledge Graph traversal, multi-hop reasoning, impact analysis, and centrality."""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from veritas_kg.domain.models import Entity, EntityType, Relation, UserContext
from veritas_kg.graph.extractor import DeterministicKnowledgeExtractor, KnowledgeExtractor
from veritas_kg.ingestion.parser import DocumentIngestionPipeline
from veritas_kg.security.rbac import RBACPolicyEngine
from veritas_kg.storage.sqlite_store import SQLiteKnowledgeStore


@dataclass(frozen=True)
class Subgraph:
    """RBAC-filtered k-hop neighborhood around one or more seed entities."""

    seed_entity_ids: tuple[str, ...]
    entities: tuple[Entity, ...]
    relations: tuple[Relation, ...]
    distances: dict[str, int]
    chunk_ids: tuple[str, ...]


@dataclass(frozen=True)
class PathHop:
    """Single directed or reverse traversal step with provenance."""

    from_entity_id: str
    to_entity_id: str
    relation_type: str
    direction: str  # "outgoing" or "incoming"
    evidence_chunk_id: str
    doc_id: str


@dataclass(frozen=True)
class GraphPath:
    """Shortest authorized explanation path connecting two entities."""

    source_entity_id: str
    target_entity_id: str
    hops: tuple[PathHop, ...]

    @property
    def length(self) -> int:
        return len(self.hops)


@dataclass(frozen=True)
class ImpactReport:
    """Blast-radius analysis for changes to a policy, role, control, or threshold."""

    root_entity: Entity
    max_hops: int
    impacted_entities: tuple[Entity, ...]
    impacted_policy_ids: tuple[str, ...]
    affected_doc_ids: tuple[str, ...]
    affected_chunk_ids: tuple[str, ...]
    relations: tuple[Relation, ...]


@dataclass(frozen=True)
class CentralityScore:
    """Structural importance of an authorized entity inside the Knowledge Graph."""

    entity: Entity
    degree: int
    pagerank: float


def _match_alias(query_lower: str, alias: str) -> bool:
    if len(alias.strip()) < 2:
        return False
    pattern = rf"(?<!\w){re.escape(alias.strip().lower())}(?!\w)"
    return re.search(pattern, query_lower) is not None


class KnowledgeGraphEngine:
    """Executes graph algorithms strictly on the user's pre-filtered RBAC subgraph."""

    def __init__(self, store: SQLiteKnowledgeStore, rbac: RBACPolicyEngine) -> None:
        self.store = store
        self.rbac = rbac

    def _authorized_graph(
        self,
        user: UserContext,
        *,
        as_of_date: str | None = None,
    ) -> tuple[dict[str, Entity], list[Relation]]:
        entities = self.store.get_authorized_entities(user, self.rbac, as_of_date=as_of_date)
        relations = self.store.get_authorized_relations(user, self.rbac, as_of_date=as_of_date)
        return entities, relations

    @staticmethod
    def _build_adjacency(
        relations: list[Relation],
    ) -> dict[str, list[tuple[str, Relation, str]]]:
        """Build undirected adjacency list preserving true edge direction metadata."""
        adj: dict[str, list[tuple[str, Relation, str]]] = {}
        for rel in relations:
            adj.setdefault(rel.source_entity_id, []).append(
                (rel.target_entity_id, rel, "outgoing")
            )
            adj.setdefault(rel.target_entity_id, []).append(
                (rel.source_entity_id, rel, "incoming")
            )
        return adj

    def resolve_entities_in_text(
        self,
        user: UserContext,
        text: str,
        *,
        as_of_date: str | None = None,
    ) -> list[Entity]:
        """Match authorized entities mentioned in a natural-language EN/SQ query."""
        entities, _ = self._authorized_graph(user, as_of_date=as_of_date)
        query_lower = text.lower()
        matched: list[Entity] = []

        for entity in entities.values():
            candidates = (entity.canonical_name, *entity.aliases)
            if any(_match_alias(query_lower, alias) for alias in candidates):
                matched.append(entity)

        return sorted(matched, key=lambda e: e.entity_id)

    def get_k_hop_neighborhood(
        self,
        user: UserContext,
        seed_entity_ids: Iterable[str],
        *,
        max_hops: int = 2,
        as_of_date: str | None = None,
    ) -> Subgraph:
        """Bounded BFS expanding `max_hops` from authorized seed entities."""
        if max_hops < 0:
            raise ValueError("max_hops must be non-negative.")

        entities, relations = self._authorized_graph(user, as_of_date=as_of_date)
        valid_seeds = tuple(sorted({eid for eid in seed_entity_ids if eid in entities}))
        if not valid_seeds:
            return Subgraph(
                seed_entity_ids=(),
                entities=(),
                relations=(),
                distances={},
                chunk_ids=(),
            )

        adj = self._build_adjacency(relations)
        distances: dict[str, int] = {seed: 0 for seed in valid_seeds}
        queue: deque[str] = deque(valid_seeds)
        visited_relations: dict[str, Relation] = {}

        while queue:
            current = queue.popleft()
            dist = distances[current]
            if dist >= max_hops:
                continue

            for neighbor, rel, _ in adj.get(current, ()):
                visited_relations[rel.relation_id] = rel
                if neighbor not in distances:
                    distances[neighbor] = dist + 1
                    queue.append(neighbor)

        reached_ids = sorted(distances.keys())
        chunk_map = self.store.get_chunk_ids_for_entities(
            user, self.rbac, reached_ids, as_of_date=as_of_date
        )
        chunk_ids = sorted(
            {cid for cids in chunk_map.values() for cid in cids}
            | {rel.evidence_chunk_id for rel in visited_relations.values()}
        )

        return Subgraph(
            seed_entity_ids=valid_seeds,
            entities=tuple(entities[eid] for eid in reached_ids),
            relations=tuple(sorted(visited_relations.values(), key=lambda r: r.relation_id)),
            distances=distances,
            chunk_ids=tuple(chunk_ids),
        )

    def find_shortest_path(
        self,
        user: UserContext,
        source_entity_id: str,
        target_entity_id: str,
        *,
        max_hops: int = 5,
        as_of_date: str | None = None,
    ) -> GraphPath | None:
        """Find the shortest provenance-backed path between two authorized entities."""
        entities, relations = self._authorized_graph(user, as_of_date=as_of_date)
        if source_entity_id not in entities or target_entity_id not in entities:
            return None
        if source_entity_id == target_entity_id:
            return GraphPath(
                source_entity_id=source_entity_id,
                target_entity_id=target_entity_id,
                hops=(),
            )

        adj = self._build_adjacency(relations)
        visited: set[str] = {source_entity_id}
        parent: dict[str, tuple[str, PathHop]] = {}
        queue: deque[tuple[str, int]] = deque([(source_entity_id, 0)])

        while queue:
            current, depth = queue.popleft()
            if depth >= max_hops:
                continue
            for neighbor, rel, direction in sorted(
                adj.get(current, ()), key=lambda item: (item[0], item[1].relation_id)
            ):
                if neighbor in visited:
                    continue
                visited.add(neighbor)
                hop = PathHop(
                    from_entity_id=current,
                    to_entity_id=neighbor,
                    relation_type=rel.relation_type.value,
                    direction=direction,
                    evidence_chunk_id=rel.evidence_chunk_id,
                    doc_id=rel.doc_id,
                )
                parent[neighbor] = (current, hop)
                if neighbor == target_entity_id:
                    hops: list[PathHop] = []
                    node = target_entity_id
                    while node != source_entity_id:
                        prev_node, prev_hop = parent[node]
                        hops.append(prev_hop)
                        node = prev_node
                    hops.reverse()
                    return GraphPath(
                        source_entity_id=source_entity_id,
                        target_entity_id=target_entity_id,
                        hops=tuple(hops),
                    )
                queue.append((neighbor, depth + 1))

        return None

    def analyze_impact(
        self,
        user: UserContext,
        entity_id: str,
        *,
        max_hops: int = 2,
        as_of_date: str | None = None,
    ) -> ImpactReport | None:
        """Compute blast radius of changing a policy, control, role, or threshold."""
        entities, _ = self._authorized_graph(user, as_of_date=as_of_date)
        root = entities.get(entity_id)
        if root is None:
            return None

        subgraph = self.get_k_hop_neighborhood(
            user, [entity_id], max_hops=max_hops, as_of_date=as_of_date
        )
        impacted = tuple(e for e in subgraph.entities if e.entity_id != entity_id)
        impacted_policies = tuple(
            sorted(e.entity_id for e in impacted if e.entity_type == EntityType.POLICY)
        )
        affected_docs = tuple(
            sorted({cid.split("::", 1)[0] for cid in subgraph.chunk_ids})
        )

        return ImpactReport(
            root_entity=root,
            max_hops=max_hops,
            impacted_entities=impacted,
            impacted_policy_ids=impacted_policies,
            affected_doc_ids=affected_docs,
            affected_chunk_ids=subgraph.chunk_ids,
            relations=subgraph.relations,
        )

    def compute_centrality(
        self,
        user: UserContext,
        *,
        top_k: int = 10,
        damping: float = 0.85,
        iterations: int = 30,
        as_of_date: str | None = None,
    ) -> list[CentralityScore]:
        """Rank authorized entities by undirected degree and iterative PageRank."""
        entities, relations = self._authorized_graph(user, as_of_date=as_of_date)
        if not entities:
            return []

        node_ids = sorted(entities.keys())
        n = len(node_ids)
        neighbors: dict[str, set[str]] = {nid: set() for nid in node_ids}
        for rel in relations:
            if rel.source_entity_id in neighbors and rel.target_entity_id in neighbors:
                neighbors[rel.source_entity_id].add(rel.target_entity_id)
                neighbors[rel.target_entity_id].add(rel.source_entity_id)

        ranks: dict[str, float] = {nid: 1.0 / n for nid in node_ids}
        base = (1.0 - damping) / n

        for _ in range(iterations):
            new_ranks: dict[str, float] = {nid: base for nid in node_ids}
            dangling_mass = sum(ranks[nid] for nid in node_ids if not neighbors[nid])
            dangling_share = damping * dangling_mass / n
            for nid in node_ids:
                new_ranks[nid] += dangling_share
                deg = len(neighbors[nid])
                if deg > 0:
                    contribution = damping * ranks[nid] / deg
                    for nb in neighbors[nid]:
                        new_ranks[nb] += contribution
            ranks = new_ranks

        scores = [
            CentralityScore(
                entity=entities[nid],
                degree=len(neighbors[nid]),
                pagerank=round(ranks[nid], 6),
            )
            for nid in node_ids
        ]
        scores.sort(key=lambda s: (-s.pagerank, -s.degree, s.entity.entity_id))
        return scores[:top_k]


class KnowledgeGraphService:
    """High-level orchestration facade combining ingestion, KG extraction, SQLite, and RBAC."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        pipeline: DocumentIngestionPipeline | None = None,
        extractor: KnowledgeExtractor | None = None,
        rbac: RBACPolicyEngine | None = None,
    ) -> None:
        self.store = SQLiteKnowledgeStore(db_path)
        self.pipeline = pipeline or DocumentIngestionPipeline()
        self.extractor: KnowledgeExtractor = extractor or DeterministicKnowledgeExtractor()
        self.rbac = rbac or RBACPolicyEngine()
        self.graph = KnowledgeGraphEngine(self.store, self.rbac)

    def close(self) -> None:
        self.store.close()

    def __enter__(self) -> KnowledgeGraphService:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def ingest_file(self, path: Path) -> str:
        result = self.pipeline.ingest_file(path)
        extracted = self.extractor.extract(result)
        return self.store.upsert_document_bundle(
            result,
            entities=extracted.entities,
            chunk_entity_links=extracted.chunk_entity_links,
            relations=extracted.relations,
        )

    def ingest_text(self, raw_content: str, *, source_path: str) -> str:
        result = self.pipeline.ingest_text(raw_content, source_path=source_path)
        extracted = self.extractor.extract(result)
        return self.store.upsert_document_bundle(
            result,
            entities=extracted.entities,
            chunk_entity_links=extracted.chunk_entity_links,
            relations=extracted.relations,
        )

    def ingest_directory(self, directory: Path) -> dict[str, str]:
        statuses: dict[str, str] = {}
        for result in self.pipeline.ingest_directory(directory):
            extracted = self.extractor.extract(result)
            status = self.store.upsert_document_bundle(
                result,
                entities=extracted.entities,
                chunk_entity_links=extracted.chunk_entity_links,
                relations=extracted.relations,
            )
            statuses[result.document.doc_id] = status
        return statuses
