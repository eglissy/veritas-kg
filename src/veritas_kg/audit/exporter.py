"""Cryptographically sealed Compliance Audit Evidence Bundle & Executive Dossier Exporter."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from veritas_kg import __version__
from veritas_kg.domain.models import UserContext

if TYPE_CHECKING:
    from veritas_kg.engine import VeritasEngine


def compute_bundle_seal(payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 seal over the canonical JSON payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_bundle_seal(bundle: dict[str, Any]) -> tuple[bool, str]:
    """Verify that an exported audit evidence bundle has not been modified after signing."""
    seal = bundle.get("bundle_sha256")
    payload = bundle.get("payload")
    if not isinstance(seal, str) or not isinstance(payload, dict):
        return False, "Missing 'bundle_sha256' or 'payload' structure."
    expected = compute_bundle_seal(payload)
    if seal != expected:
        return False, f"Tampered bundle detected: expected {expected[:12]}..., found {seal[:12]}..."
    return True, f"Bundle SHA-256 seal verified ({seal[:16]}...)."


class AuditBundleExporter:
    """Builds RBAC-scoped, SHA-256-sealed compliance evidence bundles and Markdown dossiers."""

    def build_signed_bundle(
        self,
        engine: VeritasEngine,
        user: UserContext,
        *,
        fx_eur_to_all: float = 98.5,
        as_of_date: str | None = None,
        audit_limit: int = 50,
    ) -> dict[str, Any]:
        """Assemble a complete RBAC-trimmed governance snapshot and seal it with SHA-256."""
        auth_docs = engine.store.get_authorized_documents(user, engine.rbac, as_of_date=as_of_date)
        topology = engine.compute_graph_topology(user, top_k=8, as_of_date=as_of_date)
        timeline = engine.compute_governance_timeline(user)
        compliance = engine.run_compliance_audit(user, fx_eur_to_all=fx_eur_to_all)
        chain_valid, chain_msg = engine.verify_audit_integrity()

        # Restrict exported ledger entries to the requesting user unless executive/auditor clearance
        ledger_user_filter = None if user.clearance.name in ("CONFIDENTIAL", "RESTRICTED") else user.user_id
        ledger_entries = engine.get_audit_logs(limit=audit_limit, user_id=ledger_user_filter)

        payload: dict[str, Any] = {
            "schema_version": "1.0",
            "engine_version": __version__,
            "exported_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "principal": {
                "user_id": user.user_id,
                "tenant_id": user.tenant_id,
                "department": user.department,
                "clearance": user.clearance.name,
                "roles": sorted(user.roles),
            },
            "as_of_date": as_of_date,
            "authorized_documents": [
                {
                    "doc_id": d.doc_id,
                    "title": d.title,
                    "language": d.language,
                    "version": d.version,
                    "effective_date": d.effective_date,
                    "clearance": d.access_policy.clearance.name,
                    "content_hash": d.content_hash,
                }
                for d in auth_docs
            ],
            "graph_topology": asdict(topology),
            "governance_timeline": [asdict(s) for s in timeline],
            "compliance_audit": asdict(compliance),
            "audit_ledger": {
                "chain_valid": chain_valid,
                "chain_message": chain_msg,
                "entry_count": len(ledger_entries),
                "entries": [asdict(e) for e in ledger_entries],
            },
        }

        return {
            "bundle_sha256": compute_bundle_seal(payload),
            "signature_algorithm": "SHA-256 (canonical JSON)",
            "payload": payload,
        }

    def render_markdown_dossier(self, bundle: dict[str, Any]) -> str:
        """Render a clean executive Markdown audit dossier from a signed bundle."""
        seal = bundle["bundle_sha256"]
        p = bundle["payload"]
        principal = p["principal"]
        topo = p["graph_topology"]
        comp = p["compliance_audit"]
        ledger = p["audit_ledger"]

        lines = [
            "# Veritas-KG Compliance & Governance Audit Dossier",
            "",
            f"- **Exported (UTC):** `{p['exported_at_utc']}`",
            f"- **Principal:** `{principal['user_id']}` (`{principal['department']}` / `{principal['clearance']}` / `{principal['tenant_id']}`)",
            f"- **Point-in-Time Cutoff:** `{p['as_of_date'] or 'Latest'}`",
            f"- **Audit Hash-Chain Status:** `{'VALID' if ledger['chain_valid'] else 'INVALID'}` ({ledger['chain_message']})",
            f"- **Bundle Integrity Seal (SHA-256):** `{seal}`",
            "",
            "## 1. Authorized Policy Inventory",
            "",
            "| Doc ID | Version | Effective Date | Lang | Clearance | SHA-256 (Prefix) | Title |",
            "| :--- | :---: | :---: | :---: | :---: | :--- | :--- |",
        ]
        for doc in p["authorized_documents"]:
            lines.append(
                f"| `{doc['doc_id']}` | `{doc['version']}` | `{doc['effective_date']}` | "
                f"`{doc['language']}` | `{doc['clearance']}` | `{doc['content_hash'][:12]}` | {doc['title']} |"
            )

        lines.extend(
            [
                "",
                "## 2. Knowledge Graph Structural Diagnostics (Brandes Betweenness)",
                "",
                f"- **Nodes:** `{topo['node_count']}` | **Edges:** `{topo['edge_count']}` | "
                f"**Density:** `{topo['density']}` | **Connected Components:** `{topo['connected_components']}` | "
                f"**Avg Clustering:** `{topo['avg_clustering_coeff']}`",
                "",
                "| Entity | Type | Degree | Brandes Betweenness | Clustering |",
                "| :--- | :--- | ---: | ---: | ---: |",
            ]
        )
        for bn in topo["top_bottlenecks"][:6]:
            lines.append(
                f"| {bn['canonical_name']} | `{bn['entity_type']}` | `{bn['degree']}` | "
                f"`{bn['betweenness']:.4f}` | `{bn['clustering_coeff']:.3f}` |"
            )

        lines.extend(
            [
                "",
                f"## 3. Compliance Findings (FX Rate: `{comp['fx_eur_to_all']}` ALL/EUR)",
                "",
                f"- **Total Findings:** `{comp['total_findings']}` (`{comp['high_or_critical_count']}` High/Critical)",
                "",
            ]
        )
        if comp["findings"]:
            for f in comp["findings"]:
                lines.append(
                    f"- **[{f['severity']} · {f['category']}] {f['title']}** — {f['description']} "
                    f"(`{', '.join(f['evidence_chunk_ids'])}`)"
                )
        else:
            lines.append("- No compliance findings detected within the authorized view.")

        lines.extend(
            [
                "",
                "## 4. Verification Note",
                "",
                "This dossier was generated strictly over the principal's RBAC-authorized policy scope. "
                "Verify integrity programmatically via `veritas_kg.audit.exporter.verify_bundle_seal()`.",
            ]
        )
        return "\n".join(lines) + "\n"
