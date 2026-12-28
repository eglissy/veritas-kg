"""Strict Claim-to-Citation & Quantitative Threshold Verifier for grounded enterprise RAG."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from veritas_kg.domain.models import Chunk

_CITATION_RE = re.compile(r"\[(POL-[A-Z]+-\d{3}::c\d{3})(?:\s*\|\s*[^\]]+)?\]")
_POLICY_CODE_RE = re.compile(r"\b(POL-[A-Z]+-\d{3})\b")
_QUANTITATIVE_RE = re.compile(
    r"(?:"
    r"\bEUR\s+[0-9][0-9,]*(?:\.[0-9]+)?\b"
    r"|\b[0-9][0-9,]*\s+ALL\b"
    r"|\b\d+(?:\.\d+)?%"
    r"|\b\d+(?:\.\d+)?x\b"
    r"|\b\d+\s+(?:hours?|calendar days?|business days?|years?)\b"
    r")",
    re.IGNORECASE,
)
_WORD_RE = re.compile(r"[0-9a-zA-ZÀ-ÖØ-öø-ÿ]{3,}")
_STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
        "have", "has", "must", "any", "all", "under", "based", "authorized", "policy",
        "evidence", "per", "dhe", "nga", "ose", "sipas", "nuk", "jane", "eshte",
        "kjo", "kete", "me", "te", "ne", "pas", "para", "mbi", "nen",
    }
)


def _norm_text(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text)
    stripped = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return re.sub(r"\s+", " ", stripped).strip().lower()


def _norm_quant(token: str) -> str:
    return re.sub(r"[,\s]+", " ", token.strip().lower())


def _content_tokens(text: str) -> set[str]:
    norm = _norm_text(text)
    return {
        tok
        for tok in _WORD_RE.findall(norm)
        if tok not in _STOPWORDS and not tok.isdigit()
    }


@dataclass(frozen=True)
class ClaimCheck:
    """Verification outcome for a single answer line/claim."""

    claim_text: str
    cited_chunk_ids: tuple[str, ...]
    lexical_support: float
    supported: bool


@dataclass(frozen=True)
class VerificationReport:
    """Full audit report proving whether a synthesized answer is faithfully grounded."""

    passed: bool
    groundedness_score: float
    cited_chunk_ids: tuple[str, ...]
    invalid_citations: tuple[str, ...]
    unverified_numbers: tuple[str, ...]
    unverified_policy_codes: tuple[str, ...]
    claim_checks: tuple[ClaimCheck, ...]
    failure_reasons: tuple[str, ...]


class ClaimVerifier:
    """Verifies that every citation, numeric threshold, and policy code is grounded in context."""

    def verify(
        self,
        answer_text: str,
        authorized_chunks: dict[str, Chunk],
        *,
        abstained: bool = False,
    ) -> VerificationReport:
        """Validate `answer_text` strictly against `authorized_chunks`."""
        if abstained:
            return VerificationReport(
                passed=True,
                groundedness_score=1.0,
                cited_chunk_ids=(),
                invalid_citations=(),
                unverified_numbers=(),
                unverified_policy_codes=(),
                claim_checks=(),
                failure_reasons=(),
            )

        raw_citations = _CITATION_RE.findall(answer_text)
        unique_citations = tuple(dict.fromkeys(raw_citations))
        invalid_citations = tuple(
            cid for cid in unique_citations if cid not in authorized_chunks
        )

        valid_cited_chunks = [
            authorized_chunks[cid] for cid in unique_citations if cid in authorized_chunks
        ]
        # Corpus evidence pool for numeric/policy checks is STRICTLY the cited authorized chunks
        # (or all authorized retrieved chunks if we still flag missing citations separately).
        evidence_chunks = valid_cited_chunks if valid_cited_chunks else list(authorized_chunks.values())
        combined_evidence_norm = "\n".join(
            _norm_text(f"{c.doc_id} {c.section_path} {c.clause_id or ''} {c.text}")
            for c in evidence_chunks
        )
        evidence_quants = {
            _norm_quant(m.group(0)) for m in _QUANTITATIVE_RE.finditer(combined_evidence_norm)
        }
        evidence_policies = {
            c.doc_id.upper() for c in evidence_chunks
        } | {
            m.group(1).upper()
            for c in evidence_chunks
            for m in _POLICY_CODE_RE.finditer(c.text)
        }

        # Strip citation tags before extracting answer claims & numbers
        answer_without_tags = _CITATION_RE.sub("", answer_text)

        unverified_numbers: list[str] = []
        seen_q: set[str] = set()
        for match in _QUANTITATIVE_RE.finditer(answer_without_tags):
            raw_val = match.group(0).strip()
            norm_val = _norm_quant(raw_val)
            if norm_val not in evidence_quants and norm_val not in seen_q:
                seen_q.add(norm_val)
                unverified_numbers.append(raw_val)

        unverified_policies: list[str] = []
        seen_p: set[str] = set()
        for match in _POLICY_CODE_RE.finditer(answer_without_tags):
            code = match.group(1).upper()
            if code not in evidence_policies and code not in seen_p:
                seen_p.add(code)
                unverified_policies.append(code)

        # Evaluate each factual claim line (lines starting with bullet or containing citations)
        claim_checks: list[ClaimCheck] = []
        for raw_line in answer_text.splitlines():
            line = raw_line.strip()
            if not line or line.endswith(":"):
                continue
            line_cites = tuple(dict.fromkeys(_CITATION_RE.findall(line)))
            if not line_cites and not line.startswith("-"):
                continue

            clean_line = _CITATION_RE.sub("", line).lstrip("-•* ").strip()
            claim_tokens = _content_tokens(clean_line)
            target_chunks = [
                authorized_chunks[cid] for cid in line_cites if cid in authorized_chunks
            ]
            if not target_chunks:
                claim_checks.append(
                    ClaimCheck(
                        claim_text=clean_line,
                        cited_chunk_ids=line_cites,
                        lexical_support=0.0,
                        supported=False,
                    )
                )
                continue

            ref_tokens: set[str] = set()
            for ch in target_chunks:
                ref_tokens |= _content_tokens(f"{ch.doc_id} {ch.section_path} {ch.text}")

            if not claim_tokens:
                support = 1.0
            else:
                ref_stems = {t[:5] for t in ref_tokens if len(t) >= 5}
                matched = sum(
                    1
                    for tok in claim_tokens
                    if tok in ref_tokens or (len(tok) >= 5 and tok[:5] in ref_stems)
                )
                support = matched / len(claim_tokens)

            claim_checks.append(
                ClaimCheck(
                    claim_text=clean_line,
                    cited_chunk_ids=line_cites,
                    lexical_support=round(support, 4),
                    supported=support >= 0.45,
                )
            )

        failure_reasons: list[str] = []
        if not unique_citations:
            failure_reasons.append("missing_citations")
        if invalid_citations:
            failure_reasons.append(f"invalid_citations:{list(invalid_citations)}")
        if unverified_numbers:
            failure_reasons.append(f"unverified_numbers:{unverified_numbers}")
        if unverified_policies:
            failure_reasons.append(f"unverified_policy_codes:{unverified_policies}")

        if claim_checks:
            supported_ratio = sum(1 for c in claim_checks if c.supported) / len(claim_checks)
            avg_support = sum(c.lexical_support for c in claim_checks) / len(claim_checks)
            groundedness = round(0.5 * supported_ratio + 0.5 * avg_support, 4)
        else:
            groundedness = 1.0 if (unique_citations and not failure_reasons) else 0.0

        if groundedness < 0.50:
            failure_reasons.append(f"low_groundedness:{groundedness}")

        passed = len(failure_reasons) == 0
        return VerificationReport(
            passed=passed,
            groundedness_score=groundedness,
            cited_chunk_ids=unique_citations,
            invalid_citations=invalid_citations,
            unverified_numbers=tuple(unverified_numbers),
            unverified_policy_codes=tuple(unverified_policies),
            claim_checks=tuple(claim_checks),
            failure_reasons=tuple(failure_reasons),
        )
