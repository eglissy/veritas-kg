"""Document ingestion, frontmatter parsing, and section-aware structural chunking."""

from veritas_kg.ingestion.parser import (
    DocumentIngestionPipeline,
    DocumentParseError,
    parse_frontmatter,
)

__all__ = ["DocumentIngestionPipeline", "DocumentParseError", "parse_frontmatter"]
