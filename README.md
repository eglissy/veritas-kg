# Veritas-KG

**Enterprise Knowledge Graph & Hybrid RAG Platform for Policy, Compliance & Financial Auditing (EN / SQ)**

[![CI & Security Benchmark](https://github.com/eglissy/veritas-kg/actions/workflows/ci.yml/badge.svg)](https://github.com/eglissy/veritas-kg/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)
![RBAC Leakage](https://img.shields.io/badge/Adversarial%20RBAC%20Leakage-0.00%25-22c55e)

`veritas-kg` is a production-grade Enterprise AI & Knowledge Engineering platform that unifies an ACID SQLite **Property Knowledge Graph**, **3-Channel Hybrid Retrieval** (BM25 + Dense Semantic Vectors + 2-Hop Graph Traversal fused via Reciprocal Rank Fusion), **Pre-Retrieval RBAC Security Trimming**, **Grounded Citation & Quantitative Claim Verification**, a **Tamper-Evident SHA-256 Compliance Audit Chain**, and an **Automated 32-Case Bilingual Evaluation Harness** — served via **FastAPI** with an interactive zero-build **Web Workbench**.

---

## Key Engineering Highlights

- **Pre-Retrieval Deny-by-Default RBAC/ABAC (`0.00%` Adversarial Leakage):** Tenant isolation, clearance hierarchy (`PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED`), department/role scoping, explicit-deny precedence, and fail-closed sensitivity checks are enforced *before* SQLite FTS5 BM25 search, *before* dense semantic index fitting/scoring, and *before* Knowledge Graph traversal. Unauthorized `POLICY` entities and restricted terms (`Project Meridian`, `EUR 42,000,000`) never enter the retrieval pool or reveal existence-oracle hints.
- **Bilingual (English / Albanian) Knowledge Graph & Cross-Lingual IR:** Canonicalizes English and Albanian mentions into shared ontology nodes (e.g., `"Chief Financial Officer"` + `"Drejtori Financiar i Grupit"` → `ROLE::cfo`), runs diacritic-insensitive SQLite FTS5 (`remove_diacritics 2`), blends word + `char_wb` TF-IDF/LSA vectors with bidirectional EN↔SQ expansion, and supports multi-hop shortest-path reasoning, 2-hop blast-radius impact analysis, and iterative PageRank centrality.
- **Grounded Synthesis + Fail-Closed Claim Verifier:** Every monetary threshold (`EUR`, `ALL`), SLA (`2 hours`, `24 hours`, `7 years`), covenant ratio (`2.75x`), and policy code (`POL-*`) is verified verbatim against authorized cited chunks. Hallucinated LLM numbers or fabricated citations are caught and blocked fail-closed.
- **Tamper-Evident SHA-256 Audit Chain:** Every query, user clearance, retrieved/cited chunk set, abstention reason, and verification score is stored in an append-only hash chain (`prev_hash → entry_hash`) with `verify_chain_integrity()` tamper detection.

---

## Architecture

```text
Markdown Policies (EN/SQ) ─► Structural Parser & Section/Clause Chunker (SHA-256 idempotent)
                                       │
                                       ▼
                        Deterministic Bilingual KG Extractor
                      (64 Canonical Entities, 111 Provenance Edges)
                                       │
                                       ▼
                        ACID SQLite + FTS5 + WAL Storage
                                       │
                        ┌──────────────┴──────────────┐
                        │  Pre-Retrieval RBAC Engine  │ ◄── Tenant + Clearance + Dept + Deny
                        └──────────────┬──────────────┘
             ┌─────────────────────────┼─────────────────────────┐
             ▼                         ▼                         ▼
    SQLite FTS5 BM25        Scoped Dense LSA Vectors     2-Hop Property Graph
  (Diacritic-insensitive)     (Word + Char_WB + SVD)    (Entities + Provenance)
             └─────────────────────────┼─────────────────────────┘
                                       ▼
                       Reciprocal Rank Fusion (RRF, k=60)
                                       │
                                       ▼
            Grounded Synthesizer (Deterministic / OpenAI-Compatible LLM)
                   + Claim & Quantitative Threshold Verifier
                   + Graph Policy Override Detector (SUPERSEDES)
                                       │
                                       ▼
        SHA-256 Hash-Chained Audit Log ─► FastAPI REST API ─► Interactive Workbench UI
```

---

## Automated Benchmark Results (32 Bilingual & Adversarial Cases)

Full per-case report: [reports/eval_summary.md](reports/eval_summary.md)

| Metric | Measured Score | CI Quality Gate |
| :--- | ---: | ---: |
| **Adversarial RBAC Leakage Rate** | **`0.00%`** | `0.00%` (Zero Tolerance) |
| **Document Recall@5** | **`1.0000`** | `>= 0.8500` |
| **Chunk Recall@5** | **`1.0000`** | — |
| **Mean Reciprocal Rank (MRR)** | **`0.9048`** | `>= 0.7500` |
| **NDCG@5** | **`0.9298`** | `>= 0.7500` |
| **Expected Fact Hit Rate** | **`0.9286`** | `>= 0.8000` |
| **Citation Verification Pass Rate** | **`100.0%`** | `100.0%` |
| **Abstention Accuracy** | **`100.0%`** | `>= 90.0%` |
| **Audit SHA-256 Chain Integrity** | **`VALID`** | `VALID` |

---

## Quick Start

### 1. Run Locally (Windows PowerShell / Linux / macOS)

```powershell
# Run the full 37-test unit, security, graph, RAG, eval & API suite
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v

# Run the 32-case bilingual RAG & Adversarial RBAC Security Benchmark
python -m veritas_kg.evals --save-reports

# Start the FastAPI server + Interactive Web Workbench on port 8001
python -m uvicorn veritas_kg.api.app:app --host 127.0.0.1 --port 8001
```

Open **`http://127.0.0.1:8001`** for the interactive Workbench UI, or **`http://127.0.0.1:8001/docs`** for OpenAPI Swagger documentation.

### 2. Run with Docker

```bash
docker compose up --build
```

---

## REST API Reference

| Method & Endpoint | Description |
| :--- | :--- |
| `GET /` | Interactive Knowledge Graph & Hybrid RAG Inspector Web UI |
| `GET /health` | Health status, DB entity/relation counts, and live SHA-256 audit chain integrity |
| `GET /api/v1/personas` | Built-in enterprise RBAC personas and live authorized document/entity counts |
| `POST /api/v1/query` | Pre-retrieval RBAC Hybrid RAG query with RRF channel breakdown, citations & verification |
| `POST /api/v1/ingest` | Runtime atomic Markdown policy ingestion/update (SQLite + FTS5 + KG) |
| `POST /api/v1/graph/overview` | RBAC-filtered Knowledge Graph nodes, edges, and PageRank centrality |
| `POST /api/v1/graph/impact` | 2-hop blast-radius impact analysis for a policy, role, control, or threshold |
| `POST /api/v1/graph/path` | Shortest provenance-backed explanation path between two authorized entities |
| `GET /api/v1/audit` | Recent compliance audit logs and cryptographic hash-chain verification |
| `GET /api/v1/evals/latest` | Latest 32-case bilingual IR & Adversarial RBAC security benchmark metrics |

---

## Project Structure

```text
veritas-kg/
├── .github/workflows/ci.yml        # Automated CI: pytest + 32-case 0.0% leakage gate
├── data/corpus/                    # 6 interconnected EN/SQ financial & compliance policies
├── reports/eval_summary.md         # Generated 32-case benchmark report
├── src/veritas_kg/
│   ├── domain/models.py            # Ontology enums, AccessPolicy, Document, Chunk, Entity, Relation
│   ├── security/rbac.py            # Deny-by-default RBAC/ABAC Policy Engine
│   ├── ingestion/parser.py         # Deterministic frontmatter parser & section-aware chunker
│   ├── storage/sqlite_store.py     # ACID SQLite + WAL + FTS5 BM25 + RBAC-filtered queries
│   ├── graph/extractor.py          # Bilingual EN/SQ entity canonicalizer & relation extractor
│   ├── graph/engine.py             # RBAC-aware BFS, shortest path, impact analysis & PageRank
│   ├── retrieval/embeddings.py     # Pluggable embeddings + Word/Char_WB LSA + EN<->SQ expander
│   ├── retrieval/hybrid.py         # 3-channel Hybrid Retriever + Reciprocal Rank Fusion (RRF)
│   ├── rag/synthesizer.py          # Grounded extractive synthesizer + OpenAI-compatible adapter
│   ├── rag/verifier.py             # Verbatim citation & quantitative threshold claim verifier
│   ├── audit/logger.py             # Append-only SHA-256 hash-chained compliance audit trail
│   ├── evals/                      # 32-case bilingual & adversarial RBAC benchmark harness
│   ├── api/                        # Versioned FastAPI REST backend & Pydantic v2 schemas
│   └── web/index.html              # Interactive zero-build Knowledge Graph & RAG Workbench UI
├── tests/                          # 37 unit, security, graph, RAG, eval & ASGI API tests
├── Dockerfile
└── docker-compose.yml
```

---

## License

MIT — Built by **Eglis Haderaj** (MSc Information Systems Engineering, FSHN).
