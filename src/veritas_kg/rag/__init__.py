"""Grounded RAG synthesis, citation verification, and policy conflict detection."""

from veritas_kg.rag.synthesizer import (
    AnswerSynthesizer,
    Citation,
    DeterministicGroundedSynthesizer,
    DraftAnswer,
    OpenAICompatibleSynthesizer,
    PolicyAlert,
    detect_language,
    detect_policy_alerts,
)
from veritas_kg.rag.verifier import ClaimCheck, ClaimVerifier, VerificationReport

__all__ = [
    "AnswerSynthesizer",
    "Citation",
    "ClaimCheck",
    "ClaimVerifier",
    "DeterministicGroundedSynthesizer",
    "DraftAnswer",
    "OpenAICompatibleSynthesizer",
    "PolicyAlert",
    "VerificationReport",
    "detect_language",
    "detect_policy_alerts",
]
