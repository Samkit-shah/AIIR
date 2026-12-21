"""The seam to the Anthropic API: client creation, fallbacks, token accounting, readable errors."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


def make_client(api_key: str | None = None) -> Any:
    """Anthropic client from an explicit key, or from the server's environment."""
    import anthropic

    # Investigations run for minutes over many calls, so ride out rate limits and overloads.
    options: dict[str, Any] = {"max_retries": 5}
    if api_key:
        options["api_key"] = api_key
    return anthropic.Anthropic(**options)


def choose_client(api_key: str | None, server_has_key: bool) -> Any | None:
    """Client for a key the person entered, else the server's own, else None for rules-only work."""
    key = (api_key or "").strip()
    if key:
        return make_client(key)
    return make_client() if server_has_key else None


def fallback_options(model: str) -> dict[str, Any]:
    """Server-side refusal fallbacks, which need the beta Messages API.

    Sessions under investigation are full of leaked secrets, injected instructions
    and exploit-shaped code, which can trip a safety classifier by mistake.
    Supported on the Opus 5.x / Fable / Sonnet 5.5 line.
    """
    if model.startswith(("claude-opus-5", "claude-fable-5", "claude-sonnet-5-5")):
        return {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
    return {}


@dataclass
class Usage:
    """Tokens spent on one piece of work, added up over its API calls."""

    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_input_tokens: int = 0
    cache_creation_input_tokens: int = 0

    def add(self, response: Any) -> None:
        usage = getattr(response, "usage", None)
        self.calls += 1
        for name in ("input_tokens", "output_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"):
            setattr(self, name, getattr(self, name) + (getattr(usage, name, None) or 0))

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


def is_credential_error(exc: Exception) -> bool:
    """True when retrying with the same key cannot help."""
    return getattr(exc, "status_code", None) in (401, 403)


def explain_error(exc: Exception) -> str:
    """What went wrong and what to do about it, for the person watching the run."""
    status = getattr(exc, "status_code", None)
    if status == 401:
        return "Anthropic rejected the API key. Check that it is complete and still active, then run again."
    if status == 403:
        return "This API key isn't allowed to use the selected model. Check the key's workspace permissions or AIIR_MODEL."
    if status == 429:
        return "Anthropic's rate limit was still in force after several retries. Wait a minute, then run again."
    if status in (500, 502, 503, 529):
        return "The Anthropic API is temporarily unavailable. Run the investigation again in a few minutes."
    if type(exc).__name__ in ("APIConnectionError", "APITimeoutError"):
        return "Could not reach the Anthropic API. Check the server's network access to api.anthropic.com, then run again."
    return str(exc) or type(exc).__name__
