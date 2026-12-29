# Veritas-KG

**Enterprise Knowledge Graph & Hybrid RAG Platform for Policy, Compliance & Financial Auditing**

`veritas-kg` is a production-oriented Enterprise AI system combining an ACID SQLite **Property Knowledge Graph**, **Hybrid Retrieval** (BM25 + Dense Semantic Vectors + Multi-Hop Graph Traversal fused via Reciprocal Rank Fusion), **Pre-Retrieval RBAC Security Trimming**, **Grounded Citation Verification**, and an **Automated Evaluation Harness** — with native bilingual support (**English / Albanian**).

---

## Why Veritas-KG?

Enterprise RAG pipelines commonly fail in production for four reasons:
1. **Access Control Leakage:** Filtering documents *after* retrieval or relying on LLM prompt instructions leaks confidential policies. `veritas-kg` enforces deny-by-default **RBAC/ABAC security trimming before retrieval and graph traversal**.
2. **Multi-Hop Blindness:** Pure vector search misses cross-document obligations (e.g., *Procurement Policy -> Vendor Due Diligence -> Audit Escalation*). `veritas-kg` links clauses through a typed **Knowledge Graph**.
3. **Unverified Hallucinations:** Financial thresholds and compliance rules cannot be approximated. Every claim is verified against verbatim retrieved citations, with strict abstention when evidence is missing or redacted.
4. **No Quantitative Quality Gate:** Retrieval quality (`Recall@K`, `MRR`, `NDCG`), citation faithfulness, and RBAC leakage (`0.0%` target) are continuously measured through an automated eval suite.

---

## Architecture Overview

```text
Documents (EN/SQ) ─► Structural Parser & Section Chunker (SHA-256 idempotent)
                            │
                            ▼
                ┌────────────────────────┐
                │   RBAC Policy Engine   │ ◄── Deny-by-default (Tenant, Clearance, Dept, Role)
                └───────────┬────────────┘
                            │ Pre-retrieval security trimming
         ┌──────────────────┼──────────────────┐
         ▼                  ▼                  ▼
   BM25 (FTS5)      Dense Vectors      Property Knowledge Graph
  Sparse Index      Semantic Index     (Entities, Relations, k-Hop)
         └──────────────────┼──────────────────┘
                            ▼
              Reciprocal Rank Fusion (RRF)
                            ▼
        Grounded Synthesizer & Citation Verifier
                            ▼
       Immutable Audit Log + FastAPI + Graph Explorer UI
```

---

## Roadmap

- [x] **Phase 1:** Clean architecture scaffold, typed ontology & domain models, deny-by-default RBAC/ABAC policy engine, structural section-aware document ingestion, bilingual EN/SQ financial & compliance corpus, unit tests.
- [x] **Phase 2:** Persistent SQLite Property Knowledge Graph, bilingual entity/relation extraction & canonicalization, multi-hop traversal, impact analysis (blast radius), graph centrality.
- [x] **Phase 3:** Hybrid Retrieval Engine (SQLite FTS5 BM25 + Semantic Vectors + Graph Expansion + RRF) with pre-retrieval RBAC enforcement and score explainability.
- [x] **Phase 4:** Grounded RAG Answer Engine, verbatim citation & numeric claim verifier, policy conflict detector, pluggable LLM adapters, immutable compliance audit trail.
- [x] **Phase 5:** Automated 32-case Bilingual Evaluation & Adversarial RBAC Security Benchmark (`Recall@5 = 1.000`, `MRR = 0.905`, `NDCG@5 = 0.930`, `Abstention = 100%`, **`RBAC Leakage = 0.00%`**). See [reports/eval_summary.md](reports/eval_summary.md).
- [ ] **Phase 6:** Versioned FastAPI REST API, interactive Knowledge Graph & RAG Inspector Web Dashboard, Docker containerization, and GitHub Actions CI.

---

## Quick Start

```powershell
# Run the full unit & integration test suite
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v

# Run the 32-case bilingual RAG & Adversarial RBAC Security Benchmark
python -m veritas_kg.evals --save-reports
```
