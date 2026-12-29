"""ACID SQLite persistence for documents, structural chunks, and the Property Knowledge Graph."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from veritas_kg.domain.models import (
    AccessPolicy,
    Chunk,
    ClearanceLevel,
    Document,
    Entity,
    EntityType,
    IngestionResult,
    Relation,
    RelationType,
    UserContext,
)
from veritas_kg.security.rbac import RBACPolicyEngine

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS documents (
    doc_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    source_path TEXT NOT NULL,
    language TEXT NOT NULL,
    version TEXT NOT NULL,
    effective_date TEXT NOT NULL,
    owner_department TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    clearance INTEGER NOT NULL,
    allowed_departments_json TEXT NOT NULL,
    allowed_roles_json TEXT NOT NULL,
    denied_roles_json TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    raw_text TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS document_versions (
    version_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id TEXT NOT NULL,
    version TEXT NOT NULL,
    effective_date TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    raw_text TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_doc_versions_doc_id ON document_versions(doc_id, version_seq DESC);

CREATE TABLE IF NOT EXISTS chunks (
    chunk_id TEXT PRIMARY KEY,
    doc_id TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    chunk_index INTEGER NOT NULL,
    section_path TEXT NOT NULL,
    clause_id TEXT,
    language TEXT NOT NULL,
    text TEXT NOT NULL,
    word_count INTEGER NOT NULL,
    content_hash TEXT NOT NULL,
    char_start INTEGER NOT NULL,
    char_end INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS entities (
    entity_id TEXT PRIMARY KEY,
    canonical_name TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    aliases_json TEXT NOT NULL,
    properties_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chunk_entities (
    chunk_id TEXT NOT NULL REFERENCES chunks(chunk_id) ON DELETE CASCADE,
    entity_id TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
    mention_text TEXT NOT NULL,
    PRIMARY KEY (chunk_id, entity_id, mention_text)
);

CREATE TABLE IF NOT EXISTS relations (
    relation_id TEXT PRIMARY KEY,
    source_entity_id TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
    target_entity_id TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
    relation_type TEXT NOT NULL,
    evidence_chunk_id TEXT NOT NULL REFERENCES chunks(chunk_id) ON DELETE CASCADE,
    doc_id TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
    confidence REAL NOT NULL DEFAULT 1.0,
    properties_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_chunks_doc_id ON chunks(doc_id);
CREATE INDEX IF NOT EXISTS idx_chunk_entities_entity_id ON chunk_entities(entity_id);
CREATE INDEX IF NOT EXISTS idx_relations_source ON relations(source_entity_id);
CREATE INDEX IF NOT EXISTS idx_relations_target ON relations(target_entity_id);
CREATE INDEX IF NOT EXISTS idx_relations_doc_id ON relations(doc_id);

CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(
    chunk_id UNINDEXED,
    doc_id UNINDEXED,
    doc_header,
    section_path,
    clause_id,
    text,
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TABLE IF NOT EXISTS audit_logs (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    timestamp_utc TEXT NOT NULL,
    user_id TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    department TEXT NOT NULL,
    clearance TEXT NOT NULL,
    roles_json TEXT NOT NULL,
    query_text TEXT NOT NULL,
    language TEXT NOT NULL,
    authorized_doc_count INTEGER NOT NULL,
    retrieved_chunk_ids_json TEXT NOT NULL,
    cited_chunk_ids_json TEXT NOT NULL,
    seed_entity_ids_json TEXT NOT NULL,
    abstained INTEGER NOT NULL,
    abstain_reason TEXT,
    verification_passed INTEGER NOT NULL,
    groundedness_score REAL NOT NULL,
    provider_name TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"""


_FTS_TOKEN_RE = re.compile(r"[0-9A-Za-zÀ-ÖØ-öø-ÿ_-]{2,}")


def _placeholders(count: int) -> str:
    return ", ".join("?" for _ in range(count))


def _build_safe_fts_query(query: str) -> str:
    """Convert raw user text into a safe, injection-proof FTS5 OR query."""
    tokens: list[str] = []
    seen: set[str] = set()
    for raw_tok in _FTS_TOKEN_RE.findall(query):
        cleaned = raw_tok.strip("-_").lower()
        if len(cleaned) < 2 or cleaned in seen:
            continue
        seen.add(cleaned)
        # Double-quote every token so hyphens (e.g. POL-FIN-001) never trigger FTS operators
        escaped = cleaned.replace('"', '""')
        tokens.append(f'"{escaped}"')
    return " OR ".join(tokens)


class SQLiteKnowledgeStore:
    """Transactional SQLite store holding documents, chunks, and provenance-backed KG data."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._initialize()

    def _initialize(self) -> None:
        with self._conn:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL;")
            self._conn.executescript(SCHEMA_SQL)

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> SQLiteKnowledgeStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def upsert_document_bundle(
        self,
        ingestion_result: IngestionResult,
        *,
        entities: Iterable[Entity] = (),
        chunk_entity_links: Iterable[tuple[str, str, str]] = (),
        relations: Iterable[Relation] = (),
    ) -> str:
        """Atomically persist a document, its chunks, and extracted knowledge graph records.

        Returns:
            "unchanged" if the exact document content_hash is already stored,
            "inserted" for a new doc_id, or "updated" when content changed.
        """
        doc = ingestion_result.document
        existing = self._conn.execute(
            "SELECT content_hash FROM documents WHERE doc_id = ?",
            (doc.doc_id,),
        ).fetchone()

        if existing is not None and existing["content_hash"] == doc.content_hash:
            return "unchanged"

        status = "updated" if existing is not None else "inserted"

        with self._conn:
            if existing is not None:
                # Cascades delete old chunks, chunk_entities, and doc-scoped relations cleanly
                self._conn.execute("DELETE FROM chunks_fts WHERE doc_id = ?", (doc.doc_id,))
                self._conn.execute("DELETE FROM documents WHERE doc_id = ?", (doc.doc_id,))

            self._conn.execute(
                """
                INSERT INTO documents (
                    doc_id, title, source_path, language, version, effective_date,
                    owner_department, content_hash, tenant_id, clearance,
                    allowed_departments_json, allowed_roles_json, denied_roles_json,
                    tags_json, raw_text, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    doc.doc_id,
                    doc.title,
                    doc.source_path,
                    doc.language,
                    doc.version,
                    doc.effective_date,
                    doc.owner_department,
                    doc.content_hash,
                    doc.access_policy.tenant_id,
                    int(doc.access_policy.clearance),
                    json.dumps(sorted(doc.access_policy.allowed_departments)),
                    json.dumps(sorted(doc.access_policy.allowed_roles)),
                    json.dumps(sorted(doc.access_policy.denied_roles)),
                    json.dumps(list(doc.tags)),
                    doc.raw_text,
                    doc.ingested_at,
                ),
            )

            self._conn.execute(
                """
                INSERT INTO document_versions (
                    doc_id, version, effective_date, content_hash, raw_text, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    doc.doc_id,
                    doc.version,
                    doc.effective_date,
                    doc.content_hash,
                    doc.raw_text,
                    doc.ingested_at,
                ),
            )

            self._conn.executemany(
                """
                INSERT INTO chunks (
                    chunk_id, doc_id, chunk_index, section_path, clause_id,
                    language, text, word_count, content_hash, char_start, char_end
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        chunk.chunk_id,
                        chunk.doc_id,
                        chunk.chunk_index,
                        chunk.section_path,
                        chunk.clause_id,
                        chunk.language,
                        chunk.text,
                        chunk.word_count,
                        chunk.content_hash,
                        chunk.char_start,
                        chunk.char_end,
                    )
                    for chunk in ingestion_result.chunks
                ],
            )

            self._conn.executemany(
                """
                INSERT INTO chunks_fts (chunk_id, doc_id, doc_header, section_path, clause_id, text)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        chunk.chunk_id,
                        chunk.doc_id,
                        f"{doc.doc_id} {doc.title}",
                        chunk.section_path,
                        chunk.clause_id or "",
                        chunk.text,
                    )
                    for chunk in ingestion_result.chunks
                ],
            )

            for entity in entities:
                self._upsert_entity(entity)

            self._conn.executemany(
                """
                INSERT OR IGNORE INTO chunk_entities (chunk_id, entity_id, mention_text)
                VALUES (?, ?, ?)
                """,
                list(chunk_entity_links),
            )

            self._conn.executemany(
                """
                INSERT OR REPLACE INTO relations (
                    relation_id, source_entity_id, target_entity_id, relation_type,
                    evidence_chunk_id, doc_id, confidence, properties_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        rel.relation_id,
                        rel.source_entity_id,
                        rel.target_entity_id,
                        rel.relation_type.value,
                        rel.evidence_chunk_id,
                        rel.doc_id,
                        rel.confidence,
                        json.dumps(rel.properties, sort_keys=True),
                    )
                    for rel in relations
                ],
            )

            # Prune orphan entities if an updated document removed their last mention
            if status == "updated":
                self._conn.execute(
                    """
                    DELETE FROM entities
                    WHERE entity_id NOT IN (SELECT DISTINCT entity_id FROM chunk_entities)
                    """
                )

        return status

    def _upsert_entity(self, entity: Entity) -> None:
        existing = self._conn.execute(
            "SELECT aliases_json, properties_json FROM entities WHERE entity_id = ?",
            (entity.entity_id,),
        ).fetchone()
        if existing is None:
            self._conn.execute(
                """
                INSERT INTO entities (
                    entity_id, canonical_name, entity_type, aliases_json, properties_json
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    entity.entity_id,
                    entity.canonical_name,
                    entity.entity_type.value,
                    json.dumps(sorted(set(entity.aliases))),
                    json.dumps(entity.properties, sort_keys=True),
                ),
            )
            return

        merged_aliases = sorted(set(json.loads(existing["aliases_json"])) | set(entity.aliases))
        merged_props: dict[str, Any] = json.loads(existing["properties_json"])
        merged_props.update(entity.properties)
        self._conn.execute(
            """
            UPDATE entities
            SET aliases_json = ?, properties_json = ?
            WHERE entity_id = ?
            """,
            (
                json.dumps(merged_aliases),
                json.dumps(merged_props, sort_keys=True),
                entity.entity_id,
            ),
        )

    def _row_to_document(self, row: sqlite3.Row) -> Document:
        policy = AccessPolicy(
            tenant_id=row["tenant_id"],
            clearance=ClearanceLevel(row["clearance"]),
            allowed_departments=frozenset(json.loads(row["allowed_departments_json"])),
            allowed_roles=frozenset(json.loads(row["allowed_roles_json"])),
            denied_roles=frozenset(json.loads(row["denied_roles_json"])),
        )
        return Document(
            doc_id=row["doc_id"],
            title=row["title"],
            source_path=row["source_path"],
            language=row["language"],
            version=row["version"],
            effective_date=row["effective_date"],
            owner_department=row["owner_department"],
            content_hash=row["content_hash"],
            access_policy=policy,
            raw_text=row["raw_text"],
            tags=tuple(json.loads(row["tags_json"])),
            ingested_at=row["ingested_at"],
        )

    def _row_to_entity(self, row: sqlite3.Row) -> Entity:
        return Entity(
            entity_id=row["entity_id"],
            canonical_name=row["canonical_name"],
            entity_type=EntityType(row["entity_type"]),
            aliases=tuple(json.loads(row["aliases_json"])),
            properties=json.loads(row["properties_json"]),
        )

    def _row_to_relation(self, row: sqlite3.Row) -> Relation:
        return Relation(
            relation_id=row["relation_id"],
            source_entity_id=row["source_entity_id"],
            target_entity_id=row["target_entity_id"],
            relation_type=RelationType(row["relation_type"]),
            evidence_chunk_id=row["evidence_chunk_id"],
            doc_id=row["doc_id"],
            confidence=float(row["confidence"]),
            properties=json.loads(row["properties_json"]),
        )

    def list_documents(self) -> list[Document]:
        rows = self._conn.execute("SELECT * FROM documents ORDER BY doc_id").fetchall()
        return [self._row_to_document(row) for row in rows]

    def get_authorized_document(
        self,
        user: UserContext,
        rbac: RBACPolicyEngine,
        doc_id: str,
    ) -> Document | None:
        row = self._conn.execute(
            "SELECT * FROM documents WHERE doc_id = ?",
            (doc_id.strip().upper(),),
        ).fetchone()
        if row is None:
            return None
        doc = self._row_to_document(row)
        return doc if rbac.can_access_document(user, doc).allowed else None

    def get_document_versions(
        self,
        user: UserContext,
        rbac: RBACPolicyEngine,
        doc_id: str,
    ) -> list[dict[str, Any]]:
        """Return version history strictly if the user is authorized for `doc_id`."""
        if self.get_authorized_document(user, rbac, doc_id) is None:
            return []
        rows = self._conn.execute(
            """
            SELECT version_seq, doc_id, version, effective_date, content_hash, raw_text, recorded_at
            FROM document_versions
            WHERE doc_id = ?
            ORDER BY version_seq DESC
            """,
            (doc_id.strip().upper(),),
        ).fetchall()
        return [dict(row) for row in rows]

    def get_authorized_documents(
        self,
        user: UserContext,
        rbac: RBACPolicyEngine,
        *,
        as_of_date: str | None = None,
    ) -> list[Document]:
        """Return only documents passing RBAC evaluation (and optional effective_date <= as_of_date)."""
        docs = rbac.filter_documents(user, self.list_documents())
        if as_of_date and as_of_date.strip():
            cutoff = as_of_date.strip()
            docs = [d for d in docs if d.effective_date <= cutoff]
        return docs

    def get_authorized_chunks(
        self,
        user: UserContext,
        rbac: RBACPolicyEngine,
        *,
        as_of_date: str | None = None,
    ) -> list[Chunk]:
        """Return only chunks belonging to RBAC-authorized (and temporally effective) documents."""
        auth_docs = {
            doc.doc_id: doc
            for doc in self.get_authorized_documents(user, rbac, as_of_date=as_of_date)
        }
        if not auth_docs:
            return []

        doc_ids = sorted(auth_docs.keys())
        rows = self._conn.execute(
            f"SELECT * FROM chunks WHERE doc_id IN ({_placeholders(len(doc_ids))}) "
            "ORDER BY doc_id, chunk_index",
            doc_ids,
        ).fetchall()

        return [
            Chunk(
                chunk_id=row["chunk_id"],
                doc_id=row["doc_id"],
                chunk_index=row["chunk_index"],
                section_path=row["section_path"],
                clause_id=row["clause_id"],
                language=row["language"],
                text=row["text"],
                word_count=row["word_count"],
                content_hash=row["content_hash"],
                access_policy=auth_docs[row["doc_id"]].access_policy,
                char_start=row["char_start"],
                char_end=row["char_end"],
            )
            for row in rows
        ]

    def get_authorized_entities(
        self,
        user: UserContext,
        rbac: RBACPolicyEngine,
        *,
        as_of_date: str | None = None,
    ) -> dict[str, Entity]:
        """Return ONLY entities grounded in at least one RBAC-authorized & effective chunk.

        Guarantees zero metadata leakage for confidential/restricted or future-dated entities.
        """
        auth_doc_ids = sorted(
            doc.doc_id
            for doc in self.get_authorized_documents(user, rbac, as_of_date=as_of_date)
        )
        if not auth_doc_ids:
            return {}

        auth_doc_set = set(auth_doc_ids)
        stored_doc_ids = {
            row["doc_id"]
            for row in self._conn.execute("SELECT doc_id FROM documents").fetchall()
        }

        rows = self._conn.execute(
            f"""
            SELECT DISTINCT e.*
            FROM entities e
            JOIN chunk_entities ce ON ce.entity_id = e.entity_id
            JOIN chunks c ON c.chunk_id = ce.chunk_id
            WHERE c.doc_id IN ({_placeholders(len(auth_doc_ids))})
            ORDER BY e.entity_id
            """,
            auth_doc_ids,
        ).fetchall()

        authorized: dict[str, Entity] = {}
        for row in rows:
            entity = self._row_to_entity(row)
            # Enforce strict target-document RBAC & temporal cutoff for POLICY entities
            if entity.entity_type == EntityType.POLICY:
                target_doc = str(entity.properties.get("doc_id", "")).upper()
                if target_doc in stored_doc_ids and target_doc not in auth_doc_set:
                    continue
            authorized[entity.entity_id] = entity
        return authorized

    def get_authorized_relations(
        self,
        user: UserContext,
        rbac: RBACPolicyEngine,
        *,
        as_of_date: str | None = None,
    ) -> list[Relation]:
        """Return ONLY relations backed by an authorized, temporally effective document."""
        auth_doc_ids = sorted(
            doc.doc_id
            for doc in self.get_authorized_documents(user, rbac, as_of_date=as_of_date)
        )
        if not auth_doc_ids:
            return []

        auth_entities = self.get_authorized_entities(user, rbac, as_of_date=as_of_date)
        rows = self._conn.execute(
            f"""
            SELECT * FROM relations
            WHERE doc_id IN ({_placeholders(len(auth_doc_ids))})
            ORDER BY relation_id
            """,
            auth_doc_ids,
        ).fetchall()

        return [
            rel
            for rel in (self._row_to_relation(row) for row in rows)
            if rel.source_entity_id in auth_entities and rel.target_entity_id in auth_entities
        ]

    def get_chunk_ids_for_entities(
        self,
        user: UserContext,
        rbac: RBACPolicyEngine,
        entity_ids: Iterable[str],
        *,
        as_of_date: str | None = None,
    ) -> dict[str, list[str]]:
        """Map each requested entity_id to RBAC-authorized & effective chunk_ids."""
        target_ids = sorted(set(entity_ids))
        auth_doc_ids = sorted(
            doc.doc_id
            for doc in self.get_authorized_documents(user, rbac, as_of_date=as_of_date)
        )
        if not target_ids or not auth_doc_ids:
            return {}

        rows = self._conn.execute(
            f"""
            SELECT DISTINCT ce.entity_id, ce.chunk_id
            FROM chunk_entities ce
            JOIN chunks c ON c.chunk_id = ce.chunk_id
            WHERE ce.entity_id IN ({_placeholders(len(target_ids))})
              AND c.doc_id IN ({_placeholders(len(auth_doc_ids))})
            ORDER BY ce.entity_id, ce.chunk_id
            """,
            [*target_ids, *auth_doc_ids],
        ).fetchall()

        mapping: dict[str, list[str]] = {}
        for row in rows:
            mapping.setdefault(row["entity_id"], []).append(row["chunk_id"])
        return mapping

    def search_bm25_authorized(
        self,
        user: UserContext,
        rbac: RBACPolicyEngine,
        query: str,
        *,
        top_k: int = 10,
        as_of_date: str | None = None,
    ) -> list[tuple[str, float]]:
        """Run pre-filtered SQLite FTS5 BM25 search strictly over RBAC-authorized & effective docs."""
        auth_doc_ids = sorted(
            doc.doc_id
            for doc in self.get_authorized_documents(user, rbac, as_of_date=as_of_date)
        )
        fts_query = _build_safe_fts_query(query)
        if not auth_doc_ids or not fts_query or top_k <= 0:
            return []

        rows = self._conn.execute(
            f"""
            SELECT chunk_id, -bm25(chunks_fts, 0.0, 0.0, 2.5, 2.0, 1.5, 1.0) AS score
            FROM chunks_fts
            WHERE chunks_fts MATCH ?
              AND doc_id IN ({_placeholders(len(auth_doc_ids))})
            ORDER BY score DESC, chunk_id ASC
            LIMIT ?
            """,
            [fts_query, *auth_doc_ids, top_k],
        ).fetchall()
        return [(row["chunk_id"], round(float(row["score"]), 6)) for row in rows]

    def get_stats(self) -> dict[str, int]:
        """Return aggregate row counts across all core tables."""
        tables = ("documents", "chunks", "entities", "chunk_entities", "relations", "audit_logs")
        return {
            table: int(self._conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            for table in tables
        }

    @property
    def connection(self) -> sqlite3.Connection:
        """Expose underlying SQLite connection for transactional sub-modules."""
        return self._conn
