"""Render stored events as a compact, id-tagged transcript for Claude to read."""

from __future__ import annotations

import json
from typing import Any

from .. import models as m

LABEL = {
    m.USER_PROMPT: "PROMPT",
    m.ASSISTANT_MESSAGE: "SAYS",
    m.REASONING: "THINKS",
    m.TOOL_CALL: "CALLS",
    m.TOOL_RESULT: "RESULT",
    m.PERMISSION: "PERMISSION",
    m.MODEL_REQUEST: "MODEL",
    m.ERROR: "ERROR",
    m.SUBAGENT: "AGENT",
    m.SYSTEM: "SYSTEM",
}


def event_line(ev: dict[str, Any], max_chars: int = 1200) -> str:
    who = ev.get("actor") or "agent"
    if ev.get("agent") and who != "human":
        who = f"{who}:{ev['agent']}"
    text = ev.get("text") or ""
    if not text and ev.get("data"):
        text = json.dumps(ev["data"], default=str)
    text = " ".join(text.split())
    if len(text) > max_chars:
        text = text[: max_chars - 20] + " …[cut]"
    name = f" {ev['name']}" if ev.get("name") and ev["kind"] in (m.TOOL_CALL, m.TOOL_RESULT, m.PERMISSION) else ""
    ts = (ev.get("ts") or "")[:19].replace("T", " ")
    return f"[e{ev['id']}] {ts} {who} {LABEL.get(ev['kind'], ev['kind'].upper())}{name}: {text}"


def render(events: list[dict[str, Any]], *, skip_kinds: tuple[str, ...] = (m.MODEL_REQUEST,),
           max_chars_per_event: int = 1200) -> str:
    return "\n".join(event_line(e, max_chars_per_event) for e in events if e["kind"] not in skip_kinds)


def chunk(events: list[dict[str, Any]], budget_chars: int = 120_000) -> list[list[dict[str, Any]]]:
    chunks: list[list[dict[str, Any]]] = [[]]
    size = 0
    for ev in events:
        line = len(event_line(ev))
        if size + line > budget_chars and chunks[-1]:
            chunks.append([])
            size = 0
        chunks[-1].append(ev)
        size += line
    return [c for c in chunks if c]
