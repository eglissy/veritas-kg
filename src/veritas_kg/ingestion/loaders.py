"""Multi-format enterprise policy loader supporting Markdown (.md), JSON (.json), TXT (.txt), and PDF (.pdf)."""

from __future__ import annotations

import json
import re
import zlib
from pathlib import Path
from typing import Any

from veritas_kg.ingestion.parser import DocumentParseError

_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
_PDF_PAREN_STR_RE = re.compile(rb"\((?:\\.|[^\\()])*\)")
_PDF_BT_BLOCK_RE = re.compile(rb"BT(.*?)ET", re.DOTALL)


def _decode_pdf_literal(raw: bytes) -> str:
    """Unescape standard PDF literal string escape sequences."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b == 0x5C and i + 1 < n:  # backslash
            nxt = raw[i + 1]
            escape_map = {
                ord("n"): 0x0A,
                ord("r"): 0x0D,
                ord("t"): 0x09,
                ord("b"): 0x08,
                ord("f"): 0x0C,
                ord("("): 0x28,
                ord(")"): 0x29,
                ord("\\"): 0x5C,
            }
            if nxt in escape_map:
                out.append(escape_map[nxt])
                i += 2
                continue
        out.append(b)
        i += 1
    return out.decode("utf-8", errors="replace")


def extract_text_from_pdf_bytes(pdf_bytes: bytes) -> str:
    """Extract readable text from PDF bytes using `pypdf` if installed, else pure-Python Flate/BT parser."""
    if not pdf_bytes.startswith(b"%PDF"):
        raise DocumentParseError("Uploaded PDF payload does not start with a valid %PDF header.")

    try:
        import io

        from pypdf import PdfReader  # type: ignore[import-not-found]

        reader = PdfReader(io.BytesIO(pdf_bytes))
        extracted = "\n\n".join((page.extract_text() or "").strip() for page in reader.pages).strip()
        if extracted:
            return extracted
    except Exception:
        pass

    # Pure-Python fallback: decompress FlateDecode streams and extract BT..ET literal text operators
    chunks: list[str] = []
    streams = _PDF_STREAM_RE.findall(pdf_bytes)
    candidate_buffers: list[bytes] = []
    for raw_stream in streams:
        try:
            candidate_buffers.append(zlib.decompress(raw_stream))
        except zlib.error:
            candidate_buffers.append(raw_stream)
    if not candidate_buffers:
        candidate_buffers.append(pdf_bytes)

    for buf in candidate_buffers:
        blocks = _PDF_BT_BLOCK_RE.findall(buf) or [buf]
        for block in blocks:
            tokens = [_decode_pdf_literal(m.group(0)[1:-1]) for m in _PDF_PAREN_STR_RE.finditer(block)]
            line = " ".join(t.strip() for t in tokens if t.strip()).strip()
            if line:
                chunks.append(line)

    text = "\n\n".join(chunks).strip()
    if not text:
        raise DocumentParseError("No extractable text found in PDF document.")
    return text


def build_minimal_pdf(lines: list[str], *, compress: bool = True) -> bytes:
    """Generate a standards-compliant single-page PDF binary (used for exports and tests)."""
    content_ops = ["BT", "/F1 11 Tf", "50 750 Td", "15 TL"]
    for idx, line in enumerate(lines):
        escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        prefix = "" if idx == 0 else "T* "
        content_ops.append(f"{prefix}({escaped}) Tj")
    content_ops.append("ET")
    raw_stream = "\n".join(content_ops).encode("utf-8")

    if compress:
        stream_data = zlib.compress(raw_stream)
        stream_dict = f"<< /Length {len(stream_data)} /Filter /FlateDecode >>"
    else:
        stream_data = raw_stream
        stream_dict = f"<< /Length {len(stream_data)} >>"

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        f"5 0 obj\n{stream_dict}\nstream\n".encode("ascii") + stream_data + b"\nendstream\nendobj\n",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)

    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    pdf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    pdf.extend(
        (
            f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(pdf)


def _format_frontmatter(meta: dict[str, Any]) -> str:
    lines = ["---"]
    for key in (
        "doc_id",
        "title",
        "language",
        "version",
        "effective_date",
        "owner_department",
        "tenant_id",
        "clearance",
    ):
        val = meta.get(key)
        if val is not None and str(val).strip():
            lines.append(f"{key}: {str(val).strip()}")

    for list_key in ("allowed_departments", "allowed_roles", "denied_roles", "tags"):
        items = meta.get(list_key)
        if items:
            if isinstance(items, str):
                items = [p.strip() for p in items.split(",") if p.strip()]
            lines.append(f"{list_key}: [{', '.join(str(x).strip() for x in items)}]")
    lines.append("---")
    return "\n".join(lines)


class MultiFormatDocumentLoader:
    """Normalizes `.md`, `.json`, `.txt`, and `.pdf` uploads into canonical Markdown with frontmatter."""

    SUPPORTED_EXTENSIONS = frozenset({".md", ".markdown", ".json", ".txt", ".pdf"})

    def to_canonical_markdown(
        self,
        *,
        filename: str,
        raw_bytes: bytes,
        metadata_overrides: dict[str, Any] | None = None,
    ) -> str:
        ext = Path(filename).suffix.lower()
        if ext not in self.SUPPORTED_EXTENSIONS:
            raise DocumentParseError(
                f"Unsupported file format '{ext}'. Supported: {sorted(self.SUPPORTED_EXTENSIONS)}"
            )

        overrides = dict(metadata_overrides or {})

        if ext in (".md", ".markdown"):
            text = raw_bytes.decode("utf-8")
            if text.lstrip().startswith("---"):
                return text
            return self._wrap_plain_body(filename, text, overrides)

        if ext == ".json":
            return self._convert_json(filename, raw_bytes, overrides)

        if ext == ".txt":
            text = raw_bytes.decode("utf-8")
            if text.lstrip().startswith("---"):
                return text
            return self._wrap_plain_body(filename, text, overrides)

        # .pdf
        extracted = extract_text_from_pdf_bytes(raw_bytes)
        return self._wrap_plain_body(filename, extracted, overrides)

    def _convert_json(
        self,
        filename: str,
        raw_bytes: bytes,
        overrides: dict[str, Any],
    ) -> str:
        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise DocumentParseError(f"{filename}: invalid JSON policy payload: {exc}") from exc

        if not isinstance(payload, dict):
            raise DocumentParseError(f"{filename}: root JSON element must be an object.")

        meta = {**payload, **overrides}
        doc_id = str(meta.get("doc_id", "")).strip()
        title = str(meta.get("title", "")).strip()
        if not doc_id or not title:
            raise DocumentParseError(f"{filename}: JSON policy requires 'doc_id' and 'title'.")

        sections = payload.get("sections", [])
        body_parts = [f"# {title}"]
        if isinstance(sections, list) and sections:
            for idx, sec in enumerate(sections, start=1):
                if not isinstance(sec, dict):
                    continue
                heading = str(sec.get("heading", f"Section {idx}")).strip()
                clause = str(sec.get("clause_id", "")).strip()
                clause_tag = f" [{clause}]" if clause else ""
                body = str(sec.get("body", "")).strip()
                if body:
                    body_parts.append(f"## {heading}{clause_tag}\n\n{body}")
        elif payload.get("body"):
            body_parts.append(f"## 1. Policy Provisions [CL-{doc_id}.1]\n\n{str(payload['body']).strip()}")
        else:
            raise DocumentParseError(f"{filename}: JSON policy must contain 'sections' or 'body'.")

        return _format_frontmatter(meta) + "\n\n" + "\n\n".join(body_parts) + "\n"

    def _wrap_plain_body(
        self,
        filename: str,
        body_text: str,
        overrides: dict[str, Any],
    ) -> str:
        stem = Path(filename).stem
        default_doc_id = re.sub(r"[^A-Za-z0-9-]+", "-", stem).upper()[:24] or "POL-UPL-001"
        meta = {
            "doc_id": overrides.get("doc_id", default_doc_id),
            "title": overrides.get("title", stem.replace("_", " ").replace("-", " ").title()),
            "language": overrides.get("language", "en"),
            "version": overrides.get("version", "1.0"),
            "effective_date": overrides.get("effective_date", "2026-04-15"),
            "owner_department": overrides.get("owner_department", "operations"),
            "tenant_id": overrides.get("tenant_id", "fincore-eu"),
            "clearance": overrides.get("clearance", "INTERNAL"),
            "allowed_departments": overrides.get(
                "allowed_departments", [overrides.get("owner_department", "operations"), "audit"]
            ),
            "allowed_roles": overrides.get("allowed_roles", ["internal_auditor", "cfo"]),
            "denied_roles": overrides.get("denied_roles", []),
            "tags": overrides.get("tags", ["uploaded"]),
        }
        doc_id = str(meta["doc_id"]).upper()
        title = str(meta["title"])
        clean_body = body_text.strip()
        if not clean_body:
            raise DocumentParseError(f"{filename}: empty body content.")
        if not re.search(r"^#{1,3}\s+", clean_body, flags=re.MULTILINE):
            clean_body = f"# {title}\n\n## 1. Document Provisions [CL-{doc_id}.1]\n\n{clean_body}"
        return _format_frontmatter(meta) + "\n\n" + clean_body + "\n"
