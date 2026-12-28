"""Unit tests for deterministic frontmatter parsing and structural chunking."""

from __future__ import annotations

import unittest
from pathlib import Path

from veritas_kg.ingestion.parser import (
    DocumentIngestionPipeline,
    DocumentParseError,
    parse_frontmatter,
)

CORPUS_DIR = Path(__file__).resolve().parents[1] / "data" / "corpus"


class TestDocumentIngestionPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self.pipeline = DocumentIngestionPipeline(max_words=180, overlap_words=35)

    def test_frontmatter_parses_inline_and_multiline_lists(self) -> None:
        raw = """---
doc_id: POL-TEST-001
title: Sample Control Policy
language: en
clearance: INTERNAL
owner_department: finance
allowed_departments: [finance, audit]
tags:
  - compliance
  - controls
---

# Sample Control Policy

## 1. Overview [CL-TEST-001.1]

This is a sample control requirement exceeding EUR 10,000.
"""
        metadata, body = parse_frontmatter(raw, source_name="test.md")
        self.assertEqual(metadata["doc_id"], "POL-TEST-001")
        self.assertEqual(metadata["allowed_departments"], ["finance", "audit"])
        self.assertEqual(metadata["tags"], ["compliance", "controls"])
        self.assertIn("EUR 10,000", body)

    def test_frontmatter_rejects_missing_required_fields(self) -> None:
        raw = """---
doc_id: POL-BAD-001
title: Missing Fields
---

# Body
Text here.
"""
        with self.assertRaises(DocumentParseError) as ctx:
            parse_frontmatter(raw, source_name="bad.md")
        self.assertIn("missing required frontmatter fields", str(ctx.exception))

    def test_structural_chunking_preserves_section_breadcrumbs_and_clauses(self) -> None:
        albanian_doc = CORPUS_DIR / "POL-FIN-005_politika_buxhetit_shqiperi.md"
        result = self.pipeline.ingest_file(albanian_doc)

        self.assertEqual(result.document.doc_id, "POL-FIN-005")
        self.assertEqual(result.document.language, "sq")
        self.assertEqual(len(result.chunks), 3)

        clause_ids = [chunk.clause_id for chunk in result.chunks]
        self.assertEqual(clause_ids, ["NEN-FIN-005.1", "NEN-FIN-005.2", "NEN-FIN-005.3"])
        self.assertIn("Pragjet e Miratimit", result.chunks[1].section_path)

    def test_idempotent_hashing_and_stable_chunk_ids(self) -> None:
        sample_file = CORPUS_DIR / "POL-FIN-001_procurement_approval_matrix.md"
        first = self.pipeline.ingest_file(sample_file)
        second = self.pipeline.ingest_file(sample_file)

        self.assertEqual(first.document.content_hash, second.document.content_hash)
        self.assertEqual(
            [(c.chunk_id, c.content_hash) for c in first.chunks],
            [(c.chunk_id, c.content_hash) for c in second.chunks],
        )

    def test_oversized_paragraph_splits_with_bounded_overlap(self) -> None:
        small_pipeline = DocumentIngestionPipeline(max_words=25, overlap_words=5)
        words = " ".join(f"word{i}" for i in range(60))
        raw = f"""---
doc_id: POL-LONG-001
title: Long Section Test
language: en
clearance: INTERNAL
owner_department: audit
allowed_departments: [audit]
---

# Long Section Test

## 1. Verbose Clause [CL-LONG-001.1]

{words}
"""
        result = small_pipeline.ingest_text(raw, source_path="long.md")
        self.assertGreaterEqual(len(result.chunks), 3)
        for chunk in result.chunks:
            self.assertLessEqual(chunk.word_count, 25)
            self.assertEqual(chunk.clause_id, "CL-LONG-001.1")

        # Verify overlap continuity between chunk 0 and chunk 1
        c0_tail = result.chunks[0].text.split()[-5:]
        c1_head = result.chunks[1].text.split()[:5]
        self.assertEqual(c0_tail, c1_head)

    def test_full_bilingual_corpus_ingests_cleanly(self) -> None:
        results = self.pipeline.ingest_directory(CORPUS_DIR)
        self.assertEqual(len(results), 6)

        languages = {res.document.language for res in results}
        self.assertEqual(languages, {"en", "sq"})

        total_chunks = sum(len(res.chunks) for res in results)
        self.assertGreaterEqual(total_chunks, 15)

        for res in results:
            for chunk in res.chunks:
                self.assertTrue(chunk.chunk_id.startswith(f"{res.document.doc_id}::c"))
                self.assertGreater(chunk.word_count, 0)
                self.assertLess(chunk.char_start, chunk.char_end)
                self.assertIsNotNone(chunk.clause_id)


if __name__ == "__main__":
    unittest.main()
