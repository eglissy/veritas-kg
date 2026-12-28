"""Deterministic Markdown policy parser and section-aware structural chunker."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from veritas_kg.domain.models import (
    AccessPolicy,
    Chunk,
    ClearanceLevel,
    Document,
    IngestionResult,
)

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*\S)\s*$")
_CLAUSE_ID_RE = re.compile(
    r"\[(?P<bracket>(?:CL|ART|SEC|NEN)-[A-Z0-9.-]+)\]"
    r"|\b(?P<named>(?:Clause|Article|Section|Neni|Pika)\s+\d+(?:\.\d+)*)\b",
    re.IGNORECASE,
)

REQUIRED_FRONTMATTER_FIELDS = (
    "doc_id",
    "title",
    "language",
    "clearance",
    "owner_department",
)


class DocumentParseError(ValueError):
    """Raised when an enterprise document fails structural or metadata validation."""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_list(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, (list, tuple)):
        return tuple(str(item).strip().lower() for item in raw if str(item).strip())
    text = str(raw).strip()
    if not text:
        return ()
    return tuple(part.strip().lower() for part in text.split(",") if part.strip())


def parse_frontmatter(raw_content: str, *, source_name: str = "<memory>") -> tuple[dict[str, Any], str]:
    """Parse lightweight YAML-style frontmatter delimited by `---` lines.

    Supports scalar `key: value`, inline lists `key: [a, b]`, and block lists (`- item`).
    Avoids third-party YAML parsers while remaining strict and deterministic.
    """
    normalized = raw_content.replace("\r\n", "\n")
    lines = normalized.split("\n")
    if not lines or lines[0].strip() != "---":
        raise DocumentParseError(f"{source_name}: missing opening '---' frontmatter delimiter.")

    closing_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            closing_idx = idx
            break

    if closing_idx is None:
        raise DocumentParseError(f"{source_name}: missing closing '---' frontmatter delimiter.")

    metadata: dict[str, Any] = {}
    current_list_key: str | None = None

    for line_no, raw_line in enumerate(lines[1:closing_idx], start=2):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if stripped.startswith("- "):
            if current_list_key is None:
                raise DocumentParseError(
                    f"{source_name}:{line_no}: unexpected list item without parent key."
                )
            item = stripped[2:].strip().strip('"').strip("'")
            metadata[current_list_key].append(item)
            continue

        if ":" not in raw_line:
            raise DocumentParseError(
                f"{source_name}:{line_no}: expected 'key: value' entry in frontmatter."
            )

        key, value_part = raw_line.split(":", 1)
        key = key.strip()
        value = value_part.strip()
        current_list_key = None

        if not value:
            metadata[key] = []
            current_list_key = key
        elif value.startswith("[") and value.endswith("]"):
            inner = value[1:-1].strip()
            if not inner:
                metadata[key] = []
            else:
                metadata[key] = [
                    item.strip().strip('"').strip("'")
                    for item in inner.split(",")
                    if item.strip()
                ]
        else:
            metadata[key] = value.strip('"').strip("'")

    body = "\n".join(lines[closing_idx + 1 :]).lstrip("\n")
    if not body.strip():
        raise DocumentParseError(f"{source_name}: document body is empty.")

    missing = [field for field in REQUIRED_FRONTMATTER_FIELDS if not metadata.get(field)]
    if missing:
        raise DocumentParseError(
            f"{source_name}: missing required frontmatter fields: {', '.join(missing)}"
        )

    return metadata, body


@dataclass(frozen=True)
class _SectionBlock:
    section_path: str
    text: str
    char_start: int
    char_end: int


def _extract_sections(body: str, fallback_title: str) -> list[_SectionBlock]:
    """Split Markdown body into section blocks with hierarchical heading breadcrumbs."""
    heading_stack: list[tuple[int, str]] = []
    sections: list[_SectionBlock] = []

    current_lines: list[str] = []
    current_start: int | None = None
    current_end: int = 0
    current_path = fallback_title

    offset = 0
    for line in body.splitlines(keepends=True):
        line_stripped = line.rstrip("\r\n")
        match = _HEADING_RE.match(line_stripped)
        if match:
            if current_lines and any(l.strip() for l in current_lines):
                text = "".join(current_lines).strip()
                if text and current_start is not None:
                    sections.append(
                        _SectionBlock(
                            section_path=current_path,
                            text=text,
                            char_start=current_start,
                            char_end=current_end,
                        )
                    )
            level = len(match.group(1))
            title = match.group(2).strip()
            while heading_stack and heading_stack[-1][0] >= level:
                heading_stack.pop()
            heading_stack.append((level, title))
            current_path = " > ".join(item[1] for item in heading_stack)
            current_lines = []
            current_start = None
        else:
            if current_start is None and line.strip():
                current_start = offset
            if current_start is not None:
                current_lines.append(line)
                current_end = offset + len(line)
        offset += len(line)

    if current_lines and any(l.strip() for l in current_lines):
        text = "".join(current_lines).strip()
        if text and current_start is not None:
            sections.append(
                _SectionBlock(
                    section_path=current_path,
                    text=text,
                    char_start=current_start,
                    char_end=current_end,
                )
            )

    return sections


def _detect_clause_id(section_path: str, text: str) -> str | None:
    """Detect explicit clause/article identifier in heading or chunk text."""
    for candidate in (section_path, text):
        match = _CLAUSE_ID_RE.search(candidate)
        if match:
            return (match.group("bracket") or match.group("named")).strip()
    return None


def _split_long_paragraph(words: list[str], max_words: int, overlap_words: int) -> list[str]:
    """Deterministically slice an oversized paragraph with bounded word overlap."""
    step = max(1, max_words - overlap_words)
    slices: list[str] = []
    start = 0
    while start < len(words):
        end = min(len(words), start + max_words)
        slices.append(" ".join(words[start:end]))
        if end >= len(words):
            break
        start += step
    return slices


class DocumentIngestionPipeline:
    """Converts policy/audit Markdown files into canonical Documents and structural Chunks."""

    def __init__(
        self,
        *,
        default_tenant_id: str = "fincore-eu",
        max_words: int = 180,
        overlap_words: int = 35,
    ) -> None:
        if max_words <= 0:
            raise ValueError("max_words must be positive.")
        if overlap_words < 0 or overlap_words >= max_words:
            raise ValueError("overlap_words must satisfy 0 <= overlap_words < max_words.")
        self.default_tenant_id = default_tenant_id
        self.max_words = max_words
        self.overlap_words = overlap_words

    def ingest_text(self, raw_content: str, *, source_path: str) -> IngestionResult:
        """Parse and chunk a single Markdown document from raw text."""
        metadata, body = parse_frontmatter(raw_content, source_name=source_path)

        doc_id = str(metadata["doc_id"]).strip().upper()
        title = str(metadata["title"]).strip()
        language = str(metadata["language"]).strip().lower()
        version = str(metadata.get("version", "1.0")).strip()
        effective_date = str(metadata.get("effective_date", "2026-01-01")).strip()
        owner_department = str(metadata["owner_department"]).strip().lower()
        tenant_id = str(metadata.get("tenant_id", self.default_tenant_id)).strip().lower()
        clearance = ClearanceLevel.from_str(str(metadata["clearance"]))

        access_policy = AccessPolicy(
            tenant_id=tenant_id,
            clearance=clearance,
            allowed_departments=frozenset(_normalize_list(metadata.get("allowed_departments"))),
            allowed_roles=frozenset(_normalize_list(metadata.get("allowed_roles"))),
            denied_roles=frozenset(_normalize_list(metadata.get("denied_roles"))),
        )
        tags = _normalize_list(metadata.get("tags"))

        document = Document(
            doc_id=doc_id,
            title=title,
            source_path=source_path,
            language=language,
            version=version,
            effective_date=effective_date,
            owner_department=owner_department,
            content_hash=_sha256_text(body.strip()),
            access_policy=access_policy,
            raw_text=body,
            tags=tags,
        )

        chunks = self._chunk_document(document)
        if not chunks:
            raise DocumentParseError(f"{source_path}: produced zero retrievable chunks.")

        return IngestionResult(document=document, chunks=tuple(chunks))

    def ingest_file(self, path: Path) -> IngestionResult:
        """Read and ingest a single UTF-8 Markdown file from disk."""
        raw_content = path.read_text(encoding="utf-8")
        return self.ingest_text(raw_content, source_path=str(path))

    def ingest_directory(self, directory: Path) -> list[IngestionResult]:
        """Deterministically ingest all `.md` files in a directory sorted by filename."""
        if not directory.exists() or not directory.is_dir():
            raise FileNotFoundError(f"Corpus directory not found: {directory}")

        results: list[IngestionResult] = []
        for md_file in sorted(directory.glob("*.md"), key=lambda p: p.name.lower()):
            results.append(self.ingest_file(md_file))
        return results

    def _chunk_document(self, document: Document) -> list[Chunk]:
        sections = _extract_sections(document.raw_text, fallback_title=document.title)
        chunks: list[Chunk] = []
        chunk_index = 0

        for section in sections:
            paragraphs = [p.strip() for p in re.split(r"\n\s*\n", section.text) if p.strip()]
            section_texts = self._pack_paragraphs(paragraphs)

            search_cursor = section.char_start
            for chunk_text in section_texts:
                words = chunk_text.split()
                anchor = chunk_text[: min(40, len(chunk_text))]
                found_pos = document.raw_text.find(anchor, search_cursor)
                char_start = found_pos if found_pos != -1 else section.char_start
                char_end = min(len(document.raw_text), char_start + len(chunk_text))
                if found_pos != -1:
                    search_cursor = max(search_cursor, char_start)

                chunk_id = f"{document.doc_id}::c{chunk_index:03d}"
                chunks.append(
                    Chunk(
                        chunk_id=chunk_id,
                        doc_id=document.doc_id,
                        chunk_index=chunk_index,
                        section_path=section.section_path,
                        clause_id=_detect_clause_id(section.section_path, chunk_text),
                        language=document.language,
                        text=chunk_text,
                        word_count=len(words),
                        content_hash=_sha256_text(f"{section.section_path}\n{chunk_text}"),
                        access_policy=document.access_policy,
                        char_start=char_start,
                        char_end=char_end,
                    )
                )
                chunk_index += 1

        return chunks

    def _pack_paragraphs(self, paragraphs: list[str]) -> list[str]:
        """Group paragraphs into bounded chunks while preserving semantic overlap."""
        packed: list[str] = []
        buffer_paras: list[str] = []
        buffer_words = 0

        for para in paragraphs:
            para_words = para.split()
            if len(para_words) > self.max_words:
                if buffer_paras:
                    packed.append("\n\n".join(buffer_paras))
                    buffer_paras = []
                    buffer_words = 0
                packed.extend(_split_long_paragraph(para_words, self.max_words, self.overlap_words))
                continue

            if buffer_words + len(para_words) <= self.max_words:
                buffer_paras.append(para)
                buffer_words += len(para_words)
            else:
                if buffer_paras:
                    packed.append("\n\n".join(buffer_paras))
                # Carry trailing words from previous buffer as overlap context
                overlap_seed = " ".join(" ".join(buffer_paras).split()[-self.overlap_words :]) if (
                    self.overlap_words > 0 and buffer_paras
                ) else ""
                if overlap_seed and len(overlap_seed.split()) + len(para_words) <= self.max_words:
                    buffer_paras = [overlap_seed, para]
                    buffer_words = len(overlap_seed.split()) + len(para_words)
                else:
                    buffer_paras = [para]
                    buffer_words = len(para_words)

        if buffer_paras:
            packed.append("\n\n".join(buffer_paras))

        return packed
