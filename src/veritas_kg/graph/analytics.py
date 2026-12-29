"""Complex Systems Graph Analytics: Brandes Betweenness Centrality, Communities, and Temporal Timeline."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass

from veritas_kg.domain.models import Entity, EntityType, Relation, UserContext
from veritas_kg.security.rbac import RBACPolicyEngine
from veritas_kg.storage.sqlite_store import SQLiteKnowledgeStore


@dataclass(frozen=True)
class BottleneckNode:
    """Entity ranked by Brandes' shortest-path betweenness centrality."""

    entity_id: str
    canonical_name: str
    entity_type: str
    degree: int
    betweenness: float
    clustering_coeff: float


@dataclass(frozen=True)
class GovernanceCluster:
    """Cohesive functional governance community detected via deterministic Label Propagation."""

    cluster_id: str
    label: str
    member_count: int
    policy_ids: tuple[str, ...]
    top_entity_names: tuple[str, ...]


@dataclass(frozen=True)
class GraphTopologyReport:
    """Complex-network diagnostics strictly over the user's RBAC-authorized Knowledge Graph."""

    user_id: str
    clearance: str
    as_of_date: str | None
    node_count: int
    edge_count: int
    density: float
    connected_components: int
    avg_clustering_coeff: float
    top_bottlenecks: tuple[BottleneckNode, ...]
    clusters: tuple[GovernanceCluster, ...]


@dataclass(frozen=True)
class TimelineSnapshot:
    """Chronological governance milestone on a specific policy effective_date."""

    effective_date: str
    newly_effective_docs: tuple[str, ...]
    cumulative_doc_count: int
    cumulative_entity_count: int
    cumulative_relation_count: int


def _build_simple_adj(
    entities: dict[str, Entity],
    relations: list[Relation],
) -> dict[str, list[str]]:
    adj_sets: dict[str, set[str]] = {eid: set() for eid in entities}
    for rel in relations:
        u, v = rel.source_entity_id, rel.target_entity_id
        if u in adj_sets and v in adj_sets and u != v:
            adj_sets[u].add(v)
            adj_sets[v].add(u)
    return {eid: sorted(nbs) for eid, nbs in adj_sets.items()}


def _brandes_betweenness(adj: dict[str, list[str]]) -> dict[str, float]:
    """Exact unweighted undirected Brandes' algorithm in O(V * E) time.

    Reference: Ulrik Brandes (2001), "A Faster Algorithm for Betweenness Centrality".
    """
    nodes = sorted(adj.keys())
    cb: dict[str, float] = {v: 0.0 for v in nodes}
    n = len(nodes)
    if n <= 2:
        return cb

    for s in nodes:
        stack: list[str] = []
        pred: dict[str, list[str]] = {w: [] for w in nodes}
        sigma: dict[str, float] = {w: 0.0 for w in nodes}
        dist: dict[str, int] = {w: -1 for w in nodes}
        sigma[s] = 1.0
        dist[s] = 0
        queue: deque[str] = deque([s])

        while queue:
            v = queue.popleft()
            stack.append(v)
            for w in adj[v]:
                if dist[w] < 0:
                    queue.append(w)
                    dist[w] = dist[v] + 1
                if dist[w] == dist[v] + 1:
                    sigma[w] += sigma[v]
                    pred[w].append(v)

        delta: dict[str, float] = {w: 0.0 for w in nodes}
        while stack:
            w = stack.pop()
            for v in pred[w]:
                if sigma[w] > 0:
                    delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w])
            if w != s:
                cb[w] += delta[w]

    # Undirected normalization: divide by 2, then scale by 2 / ((n-1)(n-2)) => divide by (n-1)(n-2)
    scale = float((n - 1) * (n - 2))
    return {v: round(score / scale, 6) for v, score in cb.items()}


def _local_clustering(adj: dict[str, list[str]]) -> dict[str, float]:
    adj_sets = {v: set(nbs) for v, nbs in adj.items()}
    coeffs: dict[str, float] = {}
    for v, nbs in adj.items():
        k = len(nbs)
        if k < 2:
            coeffs[v] = 0.0
            continue
        links = 0
        for i in range(k):
            u = nbs[i]
            u_nbs = adj_sets[u]
            for j in range(i + 1, k):
                if nbs[j] in u_nbs:
                    links += 1
        coeffs[v] = round((2.0 * links) / (k * (k - 1)), 4)
    return coeffs


def _count_components(adj: dict[str, list[str]]) -> int:
    visited: set[str] = set()
    components = 0
    for node in sorted(adj.keys()):
        if node in visited:
            continue
        components += 1
        queue: deque[str] = deque([node])
        visited.add(node)
        while queue:
            curr = queue.popleft()
            for nb in adj[curr]:
                if nb not in visited:
                    visited.add(nb)
                    queue.append(nb)
    return components


def _detect_clusters_label_propagation(
    entities: dict[str, Entity],
    adj: dict[str, list[str]],
    *,
    max_iter: int = 15,
) -> list[GovernanceCluster]:
    """Deterministic synchronous-order Label Propagation anchored on POLICY seeds."""
    nodes = sorted(adj.keys())
    if not nodes:
        return []

    labels: dict[str, str] = {v: v for v in nodes}
    # Order non-policy nodes after policy nodes so policy identifiers naturally anchor communities
    ordered = sorted(
        nodes,
        key=lambda v: (
            0 if entities[v].entity_type == EntityType.POLICY else 1,
            -len(adj[v]),
            v,
        ),
    )

    for _ in range(max_iter):
        changed = False
        for v in ordered:
            nbs = adj[v]
            if not nbs:
                continue
            counts = Counter(labels[nb] for nb in nbs)
            best_label = min(
                counts.keys(),
                key=lambda lbl: (
                    -counts[lbl],
                    0 if entities[lbl].entity_type == EntityType.POLICY else 1,
                    lbl,
                ),
            )
            if best_label != labels[v]:
                labels[v] = best_label
                changed = True
        if not changed:
            break

    grouped: dict[str, list[str]] = {}
    for node, lbl in labels.items():
        grouped.setdefault(lbl, []).append(node)

    clusters: list[GovernanceCluster] = []
    for idx, (_, members) in enumerate(
        sorted(grouped.items(), key=lambda kv: (-len(kv[1]), kv[0])),
        start=1,
    ):
        policies = sorted(
            str(entities[m].properties.get("doc_id", entities[m].canonical_name))
            for m in members
            if entities[m].entity_type == EntityType.POLICY
        )
        ranked_members = sorted(members, key=lambda m: (-len(adj[m]), m))
        anchor = entities[ranked_members[0]].canonical_name
        cluster_label = f"Cluster {idx}: {', '.join(policies[:2])}" if policies else f"Cluster {idx}: {anchor}"
        clusters.append(
            GovernanceCluster(
                cluster_id=f"CLU-{idx:02d}",
                label=cluster_label,
                member_count=len(members),
                policy_ids=tuple(policies),
                top_entity_names=tuple(entities[m].canonical_name for m in ranked_members[:5]),
            )
        )
    return clusters


class GraphAnalyticsEngine:
    """Computes Brandes betweenness bottlenecks, clusters, and temporal governance evolution."""

    def __init__(self, store: SQLiteKnowledgeStore, rbac: RBACPolicyEngine) -> None:
        self.store = store
        self.rbac = rbac

    def compute_topology(
        self,
        user: UserContext,
        *,
        top_k: int = 8,
        as_of_date: str | None = None,
    ) -> GraphTopologyReport:
        entities = self.store.get_authorized_entities(user, self.rbac, as_of_date=as_of_date)
        relations = self.store.get_authorized_relations(user, self.rbac, as_of_date=as_of_date)
        adj = _build_simple_adj(entities, relations)

        n = len(entities)
        unique_undirected_edges = sum(len(nbs) for nbs in adj.values()) // 2
        density = round((2.0 * unique_undirected_edges) / (n * (n - 1)), 4) if n > 1 else 0.0
        components = _count_components(adj)
        betweenness = _brandes_betweenness(adj)
        clustering = _local_clustering(adj)
        avg_clust = round(sum(clustering.values()) / n, 4) if n > 0 else 0.0

        bottlenecks = [
            BottleneckNode(
                entity_id=eid,
                canonical_name=ent.canonical_name,
                entity_type=ent.entity_type.value,
                degree=len(adj[eid]),
                betweenness=betweenness[eid],
                clustering_coeff=clustering[eid],
            )
            for eid, ent in entities.items()
        ]
        bottlenecks.sort(key=lambda b: (-b.betweenness, -b.degree, b.entity_id))
        clusters = _detect_clusters_label_propagation(entities, adj)

        return GraphTopologyReport(
            user_id=user.user_id,
            clearance=user.clearance.name,
            as_of_date=as_of_date,
            node_count=n,
            edge_count=len(relations),
            density=density,
            connected_components=components,
            avg_clustering_coeff=avg_clust,
            top_bottlenecks=tuple(bottlenecks[:top_k]),
            clusters=tuple(clusters),
        )

    def compute_timeline(self, user: UserContext) -> list[TimelineSnapshot]:
        """Compute chronological Knowledge Graph growth across authorized effective dates."""
        docs = self.store.get_authorized_documents(user, self.rbac)
        by_date: dict[str, list[str]] = {}
        for d in docs:
            by_date.setdefault(d.effective_date, []).append(d.doc_id)

        snapshots: list[TimelineSnapshot] = []
        for eff_date in sorted(by_date.keys()):
            eff_docs = self.store.get_authorized_documents(user, self.rbac, as_of_date=eff_date)
            eff_entities = self.store.get_authorized_entities(user, self.rbac, as_of_date=eff_date)
            eff_relations = self.store.get_authorized_relations(user, self.rbac, as_of_date=eff_date)
            snapshots.append(
                TimelineSnapshot(
                    effective_date=eff_date,
                    newly_effective_docs=tuple(sorted(by_date[eff_date])),
                    cumulative_doc_count=len(eff_docs),
                    cumulative_entity_count=len(eff_entities),
                    cumulative_relation_count=len(eff_relations),
                )
            )
        return snapshots
