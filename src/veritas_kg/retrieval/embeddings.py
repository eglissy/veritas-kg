"""Pluggable semantic embedding providers and EN/SQ bilingual query expansion."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from typing import Protocol

import numpy as np
from scipy.sparse import hstack
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import normalize


def _strip_accents(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch))


class BilingualQueryExpander:
    """Lightweight bidirectional EN <-> SQ financial & compliance query expander.

    Allows Albanian queries to retrieve English group policies (and vice versa)
    without requiring an external translation API.
    """

    _CONCEPT_PAIRS: tuple[tuple[tuple[str, ...], tuple[str, ...]], ...] = (
        (("prokurim", "prokurimi", "prokurimit"), ("procurement", "purchase order", "vendor")),
        (("buxhet", "buxheti", "buxhetit"), ("budget", "cost center", "unbudgeted variance")),
        (("miratim", "miratimi", "miratohet", "miraton", "autorizim"), ("approval", "authorization", "sign-off")),
        (("prag", "pragu", "pragjet", "limit", "limiti"), ("threshold", "tier", "ceiling", "limit")),
        (("auditim", "auditimi", "auditimit", "audit"), ("internal audit", "audit", "finding", "remediation")),
        (("thesar", "thesari", "thesarit"), ("treasury", "wire transfer", "swift")),
        (("fature", "faturave", "ndarje artificiale"), ("split order", "split-order", "invoice")),
        (("shpenzim", "shpenzime", "shpenzimet", "jashte buxhetit"), ("expenditure", "spending", "unbudgeted variance")),
        (("drejtori financiar", "drejtorit financiar"), ("cfo", "chief financial officer")),
        (("menaxheri i prokurimit", "menaxherit te prokurimit"), ("procurement manager",)),
        (("kontrollori financiar", "kontrollorit financiar"), ("finance controller",)),
        (("drejtori i vendit",), ("country manager albania",)),
        (("pagesa", "pagesat", "nderkombetare", "transferte"), ("payment", "cross-border", "disbursement", "wire transfer")),
        (("mashtrim", "mashtrimi"), ("fraud", "business email compromise", "anomaly")),
        (("siguri", "siguria", "te dhena", "qasje"), ("security", "rbac", "data governance", "clearance")),
        (("leke", "all"), ("all", "albania", "tirane", "fincore albania")),
        (("albania", "albanian", "lek", "tirana"), ("shqiperi", "all", "buxhetit", "prokurimit")),
        (("procurement", "spending", "tier"), ("prokurimit", "shpenzimeve", "niveli")),
        (("budget", "unbudgeted"), ("buxhetit", "jashte buxhetit")),
        (("split order", "split-order"), ("ndarje artificiale", "auditimi")),
        (("swift", "wire transfer", "treasury"), ("thesarit", "pagesat nderkombetare")),
        (("pastrim", "pastrimit", "parave", "dpppp", "cash"), ("aml", "kyc", "fiu albania", "suspicious transaction")),
        (("aml", "kyc", "money laundering", "pep", "cash"), ("pastrimit", "parave", "dpppp", "ligji nr. 9917", "transaksion")),
        (("cloud", "dora", "outage", "uptime", "exit"), ("ict", "resilience", "99.95%", "vendor exit")),
    )

    def expand(self, query: str) -> str:
        """Return original query enriched with matched cross-lingual domain terms."""
        norm_query = _strip_accents(query).lower()
        additions: list[str] = []
        seen: set[str] = set()

        for triggers, expansions in self._CONCEPT_PAIRS:
            if any(re.search(rf"(?<!\w){re.escape(trig)}(?!\w)", norm_query) for trig in triggers):
                for term in expansions:
                    if term not in norm_query and term not in seen:
                        seen.add(term)
                        additions.append(term)

        if not additions:
            return query
        return f"{query} {' '.join(additions)}"


class EmbeddingProvider(Protocol):
    """Pluggable interface for local or remote (OpenAI/Gemini/Ollama) embeddings."""

    @property
    def name(self) -> str:
        ...

    def fit_transform(self, documents: Sequence[str]) -> np.ndarray:
        """Fit (if stateless/local) and return L2-normalized document matrix (N, D)."""
        ...

    def embed_query(self, query: str) -> np.ndarray:
        """Embed a single query into an L2-normalized vector (D,)."""
        ...


class LocalHybridSemanticEmbedder:
    """Zero-API-key semantic embedder combining Word + Char_WB TF-IDF and LSA (TruncatedSVD).

    Combining word bigrams with character n-grams handles Albanian inflections
    (e.g. `prokurim` / `prokurimit`) while TruncatedSVD projects documents into
    a dense latent semantic space.
    """

    def __init__(self, *, max_components: int = 48) -> None:
        self.max_components = max_components
        self._word_vec: TfidfVectorizer | None = None
        self._char_vec: TfidfVectorizer | None = None
        self._svd: TruncatedSVD | None = None

    @property
    def name(self) -> str:
        return f"local-tfidf-char-lsa-{self.max_components}"

    @staticmethod
    def _preprocess(text: str) -> str:
        return _strip_accents(text).lower()

    def fit_transform(self, documents: Sequence[str]) -> np.ndarray:
        if not documents:
            return np.zeros((0, 1), dtype=np.float32)

        cleaned = [self._preprocess(doc) for doc in documents]
        self._word_vec = TfidfVectorizer(
            ngram_range=(1, 2),
            sublinear_tf=True,
            token_pattern=r"(?u)\b[0-9a-zA-Z_-]{2,}\b",
        )
        self._char_vec = TfidfVectorizer(
            analyzer="char_wb",
            ngram_range=(3, 5),
            sublinear_tf=True,
            min_df=1,
        )

        word_mat = self._word_vec.fit_transform(cleaned)
        char_mat = self._char_vec.fit_transform(cleaned)
        combined = hstack([word_mat * 1.2, char_mat * 0.8]).tocsr()

        n_samples, n_features = combined.shape
        n_comp = min(self.max_components, n_samples - 1, n_features - 1)
        if n_comp >= 2:
            self._svd = TruncatedSVD(n_components=n_comp, random_state=42)
            dense = self._svd.fit_transform(combined)
        else:
            self._svd = None
            dense = combined.toarray()

        normalized = normalize(dense, norm="l2", axis=1)
        return np.asarray(normalized, dtype=np.float32)

    def embed_query(self, query: str) -> np.ndarray:
        if self._word_vec is None or self._char_vec is None:
            raise RuntimeError("LocalHybridSemanticEmbedder must be fitted before embed_query().")

        cleaned = [self._preprocess(query)]
        word_mat = self._word_vec.transform(cleaned)
        char_mat = self._char_vec.transform(cleaned)
        combined = hstack([word_mat * 1.2, char_mat * 0.8]).tocsr()

        if self._svd is not None:
            dense = self._svd.transform(combined)
        else:
            dense = combined.toarray()

        norm = float(np.linalg.norm(dense))
        if norm == 0.0:
            return np.zeros(dense.shape[1], dtype=np.float32)
        return np.asarray(dense[0] / norm, dtype=np.float32)
