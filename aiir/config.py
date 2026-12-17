"""Runtime settings, read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    db_path: str
    anthropic_model: str
    public_url: str
    admin_password: str | None
    max_upload_mb: int

    @property
    def llm_enabled(self) -> bool:
        """True when some Anthropic credential is configured for the server."""
        return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))


def load_settings() -> Settings:
    return Settings(
        db_path=os.environ.get("AIIR_DB", "aiir.db"),
        anthropic_model=os.environ.get("AIIR_MODEL", "claude-opus-5-5"),
        public_url=os.environ.get("AIIR_PUBLIC_URL", "http://localhost:8000").rstrip("/"),
        admin_password=os.environ.get("AIIR_ADMIN_PASSWORD") or None,
        max_upload_mb=int(os.environ.get("AIIR_MAX_UPLOAD_MB", "50")),
    )
