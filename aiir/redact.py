"""Find credentials in telemetry and replace them before anything is stored.

An incident-response store collects the worst moments of every agent session, so
it would otherwise become a pile of live credentials. Each secret is swapped for
a marker that keeps what an investigator needs:

    [REDACTED:GitHub token:ghp_DEMO…:3f9a1c2e]

that is, the kind, a short recognisable prefix where the format has one, and a
keyed fingerprint. The same secret always gets the same fingerprint within one
AIIR database, so its path between agents and tools can still be followed.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from contextlib import suppress
from dataclasses import dataclass
from typing import Any

from .models import ParsedBatch


@dataclass(frozen=True)
class SecretPattern:
    """``regex`` may name a ``secret`` group when only part of the match is sensitive."""

    label: str
    regex: re.Pattern[str]
    visible: int = 0  # leading characters that identify the format and are safe to show

    def span(self, match: re.Match[str]) -> tuple[int, int]:
        return match.span("secret") if "secret" in self.regex.groupindex else match.span()


_KEY_NAMES = r"password|passwd|pwd|secret|client_secret|api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key"

SECRET_PATTERNS = (
    SecretPattern("Private key block", re.compile(
        r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----.*?(?:-----END (?:[A-Z]+ )*PRIVATE KEY-----|\Z)", re.S)),
    SecretPattern("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"), 10),
    SecretPattern("OpenAI-style API key", re.compile(r"\bsk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|[A-Za-z0-9]{32,})"), 7),
    SecretPattern("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 8),
    SecretPattern("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})"), 8),
    SecretPattern("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}"), 8),
    SecretPattern("Slack token", re.compile(r"\bxox[abeoprs]-[A-Za-z0-9-]{10,}"), 7),
    SecretPattern("Stripe secret key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}"), 10),
    SecretPattern("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}"), 6),
    SecretPattern("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36,}"), 6),
    SecretPattern("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}"), 5),
    SecretPattern("JSON web token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    SecretPattern("Database password", re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|redis|amqps?)(?:\+\w+)?://[^\s:/@]*:(?P<secret>[^\s@/\"'\[]{3,})@")),
    SecretPattern("Authorization header", re.compile(
        r"(?i)\bauthorization\b\\?[\"']?\s*[:=]\s*\\?[\"']?(?:bearer|basic|token)\s+(?P<secret>(?![$<{\[])[^\s\"'\\]{8,})")),
    # Quoted literals only: `password = os.environ["X"]` is good practice, not a leak.
    SecretPattern("Password assignment", re.compile(
        rf"(?i)\b(?:{_KEY_NAMES})\b\\?[\"']?\s*(?:=|:)\s*\\?[\"'](?P<secret>(?![$<{{\[])[^'\"\s\\]{{8,}})")),
)

_SECRET_FIELD = re.compile(rf"(?i)^(?:{_KEY_NAMES}|authorization)$")
MARKER = re.compile(r"\[REDACTED:(?P<label>[^:\]]+):(?P<hint>[^:\]]*):(?P<fingerprint>[0-9a-f]{8})\]")


@dataclass(frozen=True)
class SecretHit:
    label: str
    hint: str  # safe to display


def find_secret(text: str) -> SecretHit | None:
    """The first credential in ``text``, whether raw or already redacted."""
    marker = MARKER.search(text)
    if marker:
        hint = " ".join(x for x in (marker["hint"], f"fingerprint {marker['fingerprint']}") if x)
        return SecretHit(marker["label"], hint)
    for pattern in SECRET_PATTERNS:
        match = pattern.regex.search(text)
        if match:
            start, _ = pattern.span(match)
            return SecretHit(pattern.label, text[start:start + pattern.visible] + "…")
    return None


class Redactor:
    def __init__(self, key: bytes) -> None:
        self._key = key

    def _marker(self, label: str, secret: str, visible: int) -> str:
        fingerprint = hmac.new(self._key, secret.encode(), hashlib.sha256).hexdigest()[:8]
        hint = secret[:visible] + "…" if visible else ""
        return f"[REDACTED:{label}:{hint}:{fingerprint}]"

    def text(self, value: str) -> str:
        for pattern in SECRET_PATTERNS:
            def swap(match: re.Match[str], pattern: SecretPattern = pattern) -> str:
                start, end = pattern.span(match)
                offset = match.start()
                whole = match.group(0)
                marker = self._marker(pattern.label, whole[start - offset:end - offset], pattern.visible)
                return whole[:start - offset] + marker + whole[end - offset:]

            value = pattern.regex.sub(swap, value)
        return value

    def value(self, value: Any) -> Any:
        """Redact strings anywhere inside a JSON-like value."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.value(v) for v in value]
        if isinstance(value, dict):
            return {k: self._field(str(k), v) for k, v in value.items()}
        return value

    def document(self, text: str) -> str:
        """Redact text that may be a JSON document, where the name of a field can be what marks a secret."""
        if text[:1] in ("{", "["):
            with suppress(ValueError, RecursionError):
                parsed = json.loads(text)
                cleaned = self.value(parsed)
                if cleaned != parsed:
                    text = json.dumps(cleaned, default=str)
        return self.text(text)

    def _field(self, name: str, value: Any) -> Any:
        cleaned = self.value(value)
        if (isinstance(value, str) and cleaned == value and _SECRET_FIELD.match(name)
                and len(value) >= 8 and value[0] not in "$<{["):
            return self._marker("Password assignment", value, 0)
        return cleaned

    def batch(self, batch: ParsedBatch) -> None:
        """Redact a parsed batch in place."""
        for event in batch.events:
            event.text = self.document(event.text) if event.text else event.text
            event.name = self.text(event.name) if event.name else event.name
            event.data = self.value(event.data)
        for info in batch.sessions.values():
            info.title = self.text(info.title) if info.title else info.title
