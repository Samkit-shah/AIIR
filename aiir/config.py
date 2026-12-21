"""Runtime settings, read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlsplit

from .models import SEVERITIES

DEFAULT_MODEL = "claude-opus-5-5"
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class ConfigError(ValueError):
    """A setting is missing or cannot be used as given."""


@dataclass(frozen=True)
class Settings:
    db_path: str = "aiir.db"
    anthropic_model: str = DEFAULT_MODEL
    public_url: str = "http://localhost:8000"
    admin_password: str | None = None
    max_upload_mb: int = 50
    allow_no_auth: bool = False
    redact_secrets: bool = True
    webhook_url: str | None = None
    alert_severity: str = "high"
    analysis_delay_s: float = 3.0
    session_hours: int = 12

    @property
    def llm_enabled(self) -> bool:
        """True when some Anthropic credential is configured for the server."""
        return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    @property
    def public_host(self) -> str | None:
        return urlsplit(self.public_url).hostname

    @property
    def https(self) -> bool:
        return self.public_url.startswith("https://")

    def check_exposure(self, bind_host: str) -> None:
        """Refuse to serve recorded agent sessions to a network without a password."""
        if bind_host not in LOOPBACK_HOSTS and not self.admin_password and not self.allow_no_auth:
            raise ConfigError(
                f"Refusing to listen on {bind_host} without a password. AIIR stores prompts, code and tool output.\n"
                "Set AIIR_ADMIN_PASSWORD, or set AIIR_ALLOW_NO_AUTH=1 if something else controls access."
            )


def _flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise ConfigError(f"{name} must be 1 or 0, not {raw!r}")


def _positive_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    try:
        value = int(raw) if raw else default
    except ValueError as exc:
        raise ConfigError(f"{name} must be a whole number, not {raw!r}") from exc
    if value <= 0:
        raise ConfigError(f"{name} must be greater than zero")
    return value


def load_settings() -> Settings:
    webhook = os.environ.get("AIIR_WEBHOOK_URL", "").strip() or None
    if webhook and urlsplit(webhook).scheme not in ("http", "https"):
        raise ConfigError("AIIR_WEBHOOK_URL must be an http or https URL")
    severity = (os.environ.get("AIIR_ALERT_SEVERITY") or "high").strip().lower()
    if severity not in SEVERITIES:
        raise ConfigError(f"AIIR_ALERT_SEVERITY must be one of {', '.join(SEVERITIES)}")
    public_url = (os.environ.get("AIIR_PUBLIC_URL") or "http://localhost:8000").strip().rstrip("/")
    if urlsplit(public_url).scheme not in ("http", "https") or not urlsplit(public_url).hostname:
        raise ConfigError(f"AIIR_PUBLIC_URL must be a full address such as https://aiir.example.com, not {public_url!r}")
    return Settings(
        db_path=os.environ.get("AIIR_DB") or "aiir.db",
        anthropic_model=os.environ.get("AIIR_MODEL") or DEFAULT_MODEL,
        public_url=public_url,
        admin_password=os.environ.get("AIIR_ADMIN_PASSWORD") or None,
        max_upload_mb=_positive_int("AIIR_MAX_UPLOAD_MB", 50),
        allow_no_auth=_flag("AIIR_ALLOW_NO_AUTH", False),
        redact_secrets=_flag("AIIR_REDACT_SECRETS", True),
        webhook_url=webhook,
        alert_severity=severity,
        session_hours=_positive_int("AIIR_SESSION_HOURS", 12),
    )
