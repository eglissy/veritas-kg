# Veritas-KG

Bilingual (English / Albanian) Knowledge Graph, Hybrid RAG, and Compliance Audit Engine for enterprise financial policies.

[![CI & Security Benchmark](https://github.com/eglissy/veritas-kg/actions/workflows/ci.yml/badge.svg)](https://github.com/eglissy/veritas-kg/actions/workflows/ci.yml)

Veritas-KG indexes structured policy documents into an ACID SQLite store with a typed property graph, enforces deny-by-default RBAC prior to retrieval and graph traversal, verifies every numeric claim and citation before returning an answer, simulates clause-level policy edits with blast-radius analysis, audits ALL/EUR threshold drift, and logs every query into a SHA-256 hash-chained audit ledger.

---

## Core Architecture

```text
Markdown Policies (EN/SQ)
  └─► Frontmatter Parser & Section/Clause Chunker (SHA-256 idempotent + version snapshots)
        └─► Bilingual Entity Canonicalizer & Provenance Relation Extractor
              └─► SQLite (WAL) + FTS5 BM25 + Property Graph Tables
                    └─► Pre-Retrieval RBAC/ABAC Policy Engine
                          ├─► Channel 1: SQLite FTS5 BM25 (unicode61, diacritic-insensitive)
                          ├─► Channel 2: Scoped Word + Char_WB TF-IDF / LSA Vectors
                          └─► Channel 3: 2-Hop Authorized Knowledge Graph Traversal
                                └─► Reciprocal Rank Fusion (k=60) + Multi-Hop MMR Planner
                                      └─► Grounded Synthesizer + Numeric/Citation Claim Verifier
                                            └─► SHA-256 Audit Ledger · FastAPI · Editorial Console
```

## Subsystems

1. **Pre-Retrieval RBAC/ABAC (`security/rbac.py`, `storage/sqlite_store.py`)**
   - Enforces tenant isolation, hierarchical clearance (`PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED`), explicit-deny precedence over allow grants, and fail-closed checks on unscoped sensitive documents.
   - Filters SQLite FTS5 queries, scoped vector index construction, graph entities (including target-document checks on cross-referenced `POLICY` nodes), and graph edges before scoring.
2. **Bilingual Knowledge Graph & Complex-Network Analytics (`graph/extractor.py`, `graph/engine.py`, `graph/analytics.py`)**
   - Merges English and Albanian aliases into canonical ontology nodes (e.g., `Chief Financial Officer` + `Drejtori Financiar i Grupit` → `ROLE::cfo`, `EU DORA`, `Ligji Nr. 9917`, `FIU Albania / DPPPP`).
   - Implements bounded BFS k-hop neighborhoods, shortest provenance-backed pathfinding, 2-hop blast-radius impact analysis, iterative PageRank centrality, **Brandes' $O(VE)$ Betweenness Centrality** (bridge bottleneck detection), and deterministic Label Propagation governance clustering.
   - Supports **Point-in-Time (`as_of_date`) Temporal Governance**: filters documents, FTS5 BM25, scoped dense vectors, and graph traversals by `effective_date <= as_of_date` for historical compliance audits.
3. **Hybrid Retrieval & Multi-Hop Planner (`retrieval/hybrid.py`, `retrieval/planner.py`)**
   - Fuses FTS5 BM25, scoped LSA dense vectors, and graph expansion via RRF with per-channel rank attribution.
   - Decomposes compound queries into sub-queries, computes cross-entity KG bridge paths, and reranks candidates with Maximal Marginal Relevance (MMR).
4. **Grounded Synthesis, Verification & Audit Ledger (`rag/`, `audit/logger.py`)**
   - Defaults to a zero-hallucination deterministic extractive synthesizer, with an optional OpenAI-compatible LLM adapter.
   - Verifies every cited chunk ID, monetary/SLA/ratio quantity, and policy code against authorized context; blocks unverified output fail-closed and abstains without leaking document existence.
   - Writes every query to an append-only SQLite SHA-256 hash chain (`prev_hash → entry_hash`) with `verify_chain_integrity()`.
5. **Policy Change-Impact Simulator, Multi-Format Loader & Compliance Auditor (`ingestion/diff.py`, `ingestion/loaders.py`, `graph/conflicts.py`, `audit/exporter.py`)**
   - Supports `.md`, `.json`, `.txt`, and binary `.pdf` ingestion (with pure-Python FlateDecode/BT fallback when `pypdf` is absent) and immutable `document_versions` snapshots.
   - Computes clause-level unified diffs, percentage threshold deltas (`HIGH` risk when relaxing ceilings or lengthening escalation SLAs), and 2-hop graph blast radius prior to commit.
   - Programmatically audits authorized policies for ALL ↔ EUR FX parity drift (configurable ALL/EUR rate), active `SUPERSEDES` overrides, and unmitigated `RISK` control gaps, and exports SHA-256-sealed JSON/Markdown compliance dossiers.

---

## Benchmark Results (40 Bilingual, Temporal & Adversarial Cases)

Full per-case report: [reports/eval_summary.md](reports/eval_summary.md)

| Metric | Score | CI Gate |
| :--- | ---: | ---: |
| Adversarial RBAC Leakage Rate | **0.00%** | `0.00%` |
| Document Recall@5 | **0.9872** | `>= 0.8500` |
| Mean Reciprocal Rank (MRR) | **0.9423** | `>= 0.7500` |
| NDCG@5 | **0.9520** | `>= 0.7500` |
| Expected Fact Hit Rate | **0.9038** | `>= 0.8000` |
| Citation Verification Pass Rate | **100.0%** | `100.0%` |
| Abstention Accuracy | **97.5%** | `>= 90.0%` |
| SHA-256 Audit Chain Integrity | **VALID** | `VALID` |

---

## Running Locally

```powershell
# 1. Run full unit, graph, retrieval, RAG, temporal, multi-format, eval, and API suite
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v

# 2. Run the 40-case bilingual, temporal & adversarial RBAC security benchmark
python -m veritas_kg eval --save-reports

# 3. Export a SHA-256-sealed executive audit dossier (Markdown or JSON)
python -m veritas_kg export-audit --persona internal_auditor --output reports/audit_dossier.md

# 4. Start the FastAPI server and interactive Swiss console on port 8001
python -m veritas_kg serve --port 8001
```

Open `http://127.0.0.1:8001` for the console UI or `http://127.0.0.1:8001/docs` for OpenAPI docs.

### Docker

```bash
docker compose up --build
```

---

## REST API

| Endpoint | Purpose |
| :--- | :--- |
| `GET /` | Interactive Policy Graph & Audit Console UI |
| `GET /health` | Service status, DB counts, and SHA-256 audit chain integrity |
| `GET /api/v1/personas` | Built-in RBAC principals and live authorized doc/entity counts |
| `POST /api/v1/query` | Pre-retrieval RBAC Hybrid RAG query with RRF trace and verification |
| `POST /api/v1/query/plan` | Compound query decomposition, KG bridge paths, and MMR reranking |
| `POST /api/v1/documents` | RBAC-filtered document corpus with metadata and version counts |
| `POST /api/v1/documents/diff` | Clause-level diff, threshold risk delta, and 2-hop blast-radius simulation |
| `POST /api/v1/ingest` | Atomic runtime Markdown policy ingestion/update |
| `POST /api/v1/ingest/upload` | Multi-format upload ingestion (`.md`, `.json`, `.txt`, `.pdf`) |
| `POST /api/v1/graph/overview` | RBAC-filtered & point-in-time graph nodes, edges, and PageRank |
| `POST /api/v1/graph/analytics` | Brandes betweenness bottlenecks, clusters, and governance timeline |
| `POST /api/v1/graph/impact` | 2-hop blast-radius impact analysis for an authorized entity |
| `POST /api/v1/graph/path` | Shortest provenance-backed explanation path between two entities |
| `POST /api/v1/compliance/audit` | FX parity drift (ALL/EUR), policy override, and risk coverage audit |
| `GET /api/v1/audit` | Append-only SHA-256 audit ledger and chain verification |
| `POST /api/v1/audit/export` | Export SHA-256-sealed compliance bundle (JSON) or executive dossier (MD) |
| `GET /api/v1/evals/latest` | Latest 40-case bilingual, temporal & RBAC benchmark report |

---

## License

MIT — Eglis Haderaj (MSc Information Systems Engineering, FSHN).
