"""What every telemetry reader shares: turning values into text, and working out who a span belongs to."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable
from typing import Any

SessionResolver = Callable[[str], str | None]

MAX_DEPTH = 50
SESSION_KEYS = ("anthropic.session.id", "gen_ai.conversation.id", "session.id", "conversation.id")


def first(attributes: dict[str, Any], *keys: str) -> Any:
    """The first of these attributes that was actually filled in."""
    return next((attributes[k] for k in keys if attributes.get(k) not in (None, "")), None)


def as_text(value: Any) -> str | None:
    """Text for an event. Long text is cut when it is saved, after redaction, so no secret is cut in half."""
    if value is None or isinstance(value, str):
        return value
    return json.dumps(value, default=str)


def digest(*parts: Any) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(json.dumps(p, sort_keys=True, default=str).encode())
        h.update(b"\x00")
    return h.hexdigest()[:24]


def maybe_json(value: Any) -> Any:
    """Parse a JSON document held in a string. Very deep ones stay text, so they can't exhaust the stack later on."""
    if isinstance(value, str) and value[:1] in ("[", "{"):
        try:
            parsed = json.loads(value)
        except (ValueError, RecursionError):
            return value
        return value if _deeper_than(parsed, MAX_DEPTH) else parsed
    return value


def _deeper_than(value: Any, levels: int) -> bool:
    children = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return any(levels == 0 or _deeper_than(child, levels - 1) for child in children)


def parts_text(parts: Iterable[dict[str, Any]], kinds: tuple[str, ...] = ("text",)) -> str:
    out = []
    for p in parts or []:
        if isinstance(p, dict) and p.get("type") in kinds:
            out.append(str(p.get("content") or p.get("text") or ""))
    return "\n".join(x for x in out if x)


def service(item: dict[str, Any]) -> str | None:
    """The sender's service name, unless it is the SDK's placeholder."""
    name = str(item.get("resource", {}).get("service.name") or "")
    return name if name and not name.startswith("unknown_service") else None


class TraceContext:
    """Which session each span or log record belongs to, and which agent ran it.

    Both are usually written on one span only, so they are looked up across the batch.
    """

    def __init__(self, items: Iterable[dict[str, Any]], resolve_trace: SessionResolver | None = None) -> None:
        self._resolve = resolve_trace
        self._session_of: dict[str, str] = {}
        self._looked_up: dict[str, str | None] = {}
        self._agent_traces: set[str] = set()
        self._by_id: dict[str, dict[str, Any]] = {}
        for sp in items:
            a, trace_id = sp["attributes"], sp.get("trace_id")
            if sp.get("span_id"):
                self._by_id[sp["span_id"]] = sp
            if not trace_id:
                continue
            key = first(a, *SESSION_KEYS)
            if key is not None:
                self._session_of.setdefault(trace_id, str(key))
            if str(sp.get("name") or "").startswith("anthropic.") or any(k.startswith("gen_ai.") for k in a):
                self._agent_traces.add(trace_id)

    def named_session(self, trace_id: str | None) -> str | None:
        """The session a trace was explicitly given, in this batch or an earlier one."""
        if not trace_id:
            return None
        if trace_id in self._session_of:
            return self._session_of[trace_id]
        if trace_id not in self._looked_up:
            self._looked_up[trace_id] = self._resolve(trace_id) if self._resolve else None
        return self._looked_up[trace_id]

    def session_key(self, item: dict[str, Any]) -> str:
        """The session of a span or log record. One that names no session gets a session per trace, or per service."""
        if named := self._named(item):
            return named
        trace_id = item.get("trace_id")
        return f"trace:{trace_id}" if trace_id else f"service:{service(item) or 'unknown'}"

    def in_agent_session(self, item: dict[str, Any]) -> bool:
        """Whether this belongs to agent work, rather than to some other part of the sender's application."""
        return item.get("trace_id") in self._agent_traces or self._named(item) is not None

    def _named(self, item: dict[str, Any]) -> str | None:
        key = (first(item["attributes"], *SESSION_KEYS) or self.named_session(item.get("trace_id"))
               or first(item.get("resource", {}), *SESSION_KEYS))
        return str(key) if key else None

    def lineage(self, sp: dict[str, Any]) -> list[dict[str, Any]]:
        """The span and its ancestors, nearest first, as far as this batch knows them."""
        chain: list[dict[str, Any]] = []
        current: dict[str, Any] | None = sp
        while current is not None and len(chain) < 20:
            chain.append(current)
            current = self._by_id.get(current.get("parent_span_id") or "")
        return chain

    def agent(self, sp: dict[str, Any]) -> str | None:
        return next((str(s["attributes"]["gen_ai.agent.name"]) for s in self.lineage(sp)
                     if s["attributes"].get("gen_ai.agent.name")), None)
