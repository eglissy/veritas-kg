"""Centralized configuration for Veritas-KG."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    """Application runtime settings with environment variable overrides."""

    app_name: str = "veritas-kg"
    environment: str = "development"
    default_tenant_id: str = "fincore-eu"
    corpus_dir: Path = PROJECT_ROOT / "data" / "corpus"
    db_path: Path = PROJECT_ROOT / "data" / "veritas_kg.db"
    chunk_max_words: int = 180
    chunk_overlap_words: int = 35
    min_chunk_words: int = 20

    @classmethod
    def from_env(cls) -> Settings:
        """Build settings from environment variables with safe defaults."""
        return cls(
            app_name=os.getenv("VERITAS_APP_NAME", cls.app_name),
            environment=os.getenv("VERITAS_ENV", cls.environment),
            default_tenant_id=os.getenv("VERITAS_TENANT_ID", cls.default_tenant_id),
            corpus_dir=Path(os.getenv("VERITAS_CORPUS_DIR", str(cls.corpus_dir))),
            db_path=Path(os.getenv("VERITAS_DB_PATH", str(cls.db_path))),
            chunk_max_words=int(os.getenv("VERITAS_CHUNK_MAX_WORDS", str(cls.chunk_max_words))),
            chunk_overlap_words=int(
                os.getenv("VERITAS_CHUNK_OVERLAP_WORDS", str(cls.chunk_overlap_words))
            ),
            min_chunk_words=int(os.getenv("VERITAS_MIN_CHUNK_WORDS", str(cls.min_chunk_words))),
        )
