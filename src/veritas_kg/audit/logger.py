"""Append-only, cryptographically hash-chained compliance audit logger (POL-SEC-004)."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from veritas_kg.domain.models import UserContext
from veritas_kg.storage.sqlite_store import SQLiteKnowledgeStore

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditEntry:
    """Single immutable audit event recording an enterprise AI query and verification."""

    seq: int
    event_id: str
    timestamp_utc: str
    user_id: str
    tenant_id: str
    department: str
    clearance: str
    roles: tuple[str, ...]
    query_text: str
    language: str
    authorized_doc_count: int
    retrieved_chunk_ids: tuple[str, ...]
    cited_chunk_ids: tuple[str, ...]
    seed_entity_ids: tuple[str, ...]
    abstained: bool
    abstain_reason: str | None
    verification_passed: bool
    groundedness_score: float
    provider_name: str
    latency_ms: float
    prev_hash: str
    entry_hash: str


def _compute_entry_hash(
    *,
    prev_hash: str,
    event_id: str,
    timestamp_utc: str,
    user_id: str,
    tenant_id: str,
    clearance: str,
    query_text: str,
    retrieved_chunk_ids_json: str,
    cited_chunk_ids_json: str,
    abstained: int,
    verification_passed: int,
    groundedness_score: float,
) -> str:
    payload = "|".join(
        [
            prev_hash,
            event_id,
            timestamp_utc,
            user_id,
            tenant_id,
            clearance,
            query_text,
            retrieved_chunk_ids_json,
            cited_chunk_ids_json,
            str(abstained),
            str(verification_passed),
            f"{groundedness_score:.4f}",
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class ComplianceAuditLogger:
    """Appends tamper-evident audit logs into SQLite and verifies hash-chain integrity."""

    def __init__(self, store: SQLiteKnowledgeStore) -> None:
        self.store = store

    def record(
        self,
        *,
        user: UserContext,
        query_text: str,
        language: str,
        authorized_doc_count: int,
        retrieved_chunk_ids: list[str] | tuple[str, ...],
        cited_chunk_ids: list[str] | tuple[str, ...],
        seed_entity_ids: list[str] | tuple[str, ...],
        abstained: bool,
        abstain_reason: str | None,
        verification_passed: bool,
        groundedness_score: float,
        provider_name: str,
        latency_ms: float,
    ) -> AuditEntry:
        conn = self.store.connection
        event_id = f"AUD-{uuid.uuid4().hex[:12].upper()}"
        timestamp_utc = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        roles_json = json.dumps(sorted(user.roles))
        retrieved_json = json.dumps(list(retrieved_chunk_ids))
        cited_json = json.dumps(list(cited_chunk_ids))
        seeds_json = json.dumps(list(seed_entity_ids))
        abstained_int = 1 if abstained else 0
        verified_int = 1 if verification_passed else 0
        rounded_score = round(float(groundedness_score), 4)
        rounded_latency = round(float(latency_ms), 2)

        with conn:
            last = conn.execute(
                "SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last["entry_hash"]) if last is not None else GENESIS_HASH
            entry_hash = _compute_entry_hash(
                prev_hash=prev_hash,
                event_id=event_id,
                timestamp_utc=timestamp_utc,
                user_id=user.user_id,
                tenant_id=user.tenant_id,
                clearance=user.clearance.name,
                query_text=query_text,
                retrieved_chunk_ids_json=retrieved_json,
                cited_chunk_ids_json=cited_json,
                abstained=abstained_int,
                verification_passed=verified_int,
                groundedness_score=rounded_score,
            )
            cursor = conn.execute(
                """
                INSERT INTO audit_logs (
                    event_id, timestamp_utc, user_id, tenant_id, department, clearance,
                    roles_json, query_text, language, authorized_doc_count,
                    retrieved_chunk_ids_json, cited_chunk_ids_json, seed_entity_ids_json,
                    abstained, abstain_reason, verification_passed, groundedness_score,
                    provider_name, latency_ms, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    timestamp_utc,
                    user.user_id,
                    user.tenant_id,
                    user.department,
                    user.clearance.name,
                    roles_json,
                    query_text,
                    language,
                    authorized_doc_count,
                    retrieved_json,
                    cited_json,
                    seeds_json,
                    abstained_int,
                    abstain_reason,
                    verified_int,
                    rounded_score,
                    provider_name,
                    rounded_latency,
                    prev_hash,
                    entry_hash,
                ),
            )
            seq = int(cursor.lastrowid or 0)

        return AuditEntry(
            seq=seq,
            event_id=event_id,
            timestamp_utc=timestamp_utc,
            user_id=user.user_id,
            tenant_id=user.tenant_id,
            department=user.department,
            clearance=user.clearance.name,
            roles=tuple(sorted(user.roles)),
            query_text=query_text,
            language=language,
            authorized_doc_count=authorized_doc_count,
            retrieved_chunk_ids=tuple(retrieved_chunk_ids),
            cited_chunk_ids=tuple(cited_chunk_ids),
            seed_entity_ids=tuple(seed_entity_ids),
            abstained=abstained,
            abstain_reason=abstain_reason,
            verification_passed=verification_passed,
            groundedness_score=rounded_score,
            provider_name=provider_name,
            latency_ms=rounded_latency,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def list_recent(self, *, limit: int = 50, user_id: str | None = None) -> list[AuditEntry]:
        conn = self.store.connection
        if user_id:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE user_id = ? ORDER BY seq DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_entry(row) for row in rows]

    def verify_chain_integrity(self) -> tuple[bool, str]:
        """Recompute every hash link from genesis to head to detect any tampering."""
        rows = self.store.connection.execute(
            "SELECT * FROM audit_logs ORDER BY seq ASC"
        ).fetchall()
        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return False, f"Broken prev_hash link at seq={row['seq']} ({row['event_id']})."
            recomputed = _compute_entry_hash(
                prev_hash=row["prev_hash"],
                event_id=row["event_id"],
                timestamp_utc=row["timestamp_utc"],
                user_id=row["user_id"],
                tenant_id=row["tenant_id"],
                clearance=row["clearance"],
                query_text=row["query_text"],
                retrieved_chunk_ids_json=row["retrieved_chunk_ids_json"],
                cited_chunk_ids_json=row["cited_chunk_ids_json"],
                abstained=int(row["abstained"]),
                verification_passed=int(row["verification_passed"]),
                groundedness_score=float(row["groundedness_score"]),
            )
            if recomputed != row["entry_hash"]:
                return False, f"Tampered payload detected at seq={row['seq']} ({row['event_id']})."
            expected_prev = row["entry_hash"]
        return True, f"Verified {len(rows)} hash-chained audit records."

    @staticmethod
    def _row_to_entry(row: object) -> AuditEntry:
        return AuditEntry(
            seq=int(row["seq"]),  # type: ignore[index]
            event_id=str(row["event_id"]),  # type: ignore[index]
            timestamp_utc=str(row["timestamp_utc"]),  # type: ignore[index]
            user_id=str(row["user_id"]),  # type: ignore[index]
            tenant_id=str(row["tenant_id"]),  # type: ignore[index]
            department=str(row["department"]),  # type: ignore[index]
            clearance=str(row["clearance"]),  # type: ignore[index]
            roles=tuple(json.loads(row["roles_json"])),  # type: ignore[index]
            query_text=str(row["query_text"]),  # type: ignore[index]
            language=str(row["language"]),  # type: ignore[index]
            authorized_doc_count=int(row["authorized_doc_count"]),  # type: ignore[index]
            retrieved_chunk_ids=tuple(json.loads(row["retrieved_chunk_ids_json"])),  # type: ignore[index]
            cited_chunk_ids=tuple(json.loads(row["cited_chunk_ids_json"])),  # type: ignore[index]
            seed_entity_ids=tuple(json.loads(row["seed_entity_ids_json"])),  # type: ignore[index]
            abstained=bool(row["abstained"]),  # type: ignore[index]
            abstain_reason=row["abstain_reason"],  # type: ignore[index]
            verification_passed=bool(row["verification_passed"]),  # type: ignore[index]
            groundedness_score=float(row["groundedness_score"]),  # type: ignore[index]
            provider_name=str(row["provider_name"]),  # type: ignore[index]
            latency_ms=float(row["latency_ms"]),  # type: ignore[index]
            prev_hash=str(row["prev_hash"]),  # type: ignore[index]
            entry_hash=str(row["entry_hash"]),  # type: ignore[index]
        )
