"""Live progress for investigations: short, human-readable lines a UI can stream.

A progress callback takes ``(kind, text)``. Kinds:
  step    an orchestration step (analysing sessions, starting the investigator)
  think   the model is working on its next move
  note    what the model said it is doing, in its own words
  tool    a read-only tool call, described in plain words
  result  what that tool call returned, in one line
  done    the report is ready
  error   the run failed or was cancelled
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

Progress = Callable[[str, str], None]


class InvestigationCancelled(Exception):
    """Someone asked for the run to stop. Raised from a progress callback, between steps."""


def silent(_kind: str, _text: str) -> None:
    return None


def describe_call(name: str, args: dict[str, Any]) -> str:
    """One plain-words line for an investigator tool call."""
    sid = args.get("session_id") or 0
    in_session = f" in session {sid}" if sid else ""
    if name == "list_sessions":
        return "Listing the agent sessions in this project"
    if name == "list_findings":
        return "Reading detector findings (secrets, risky commands, insecure code)"
    if name == "search_events":
        kind = f" {args['kind']} events" if args.get("kind") else " events"
        return f"Searching{kind}{in_session} for \"{_clip(args.get('query', ''), 80)}\""
    if name == "get_timeline":
        start = args.get("start_event_id") or 0
        return f"Reading the timeline of session {sid}" + (f" from e{start}" if start else "")
    if name == "get_event":
        return f"Opening event e{args.get('event_id')}"
    if name == "list_decisions":
        q = args.get("query")
        return "Listing recorded decisions" + (f" about \"{_clip(q, 80)}\"" if q else "") + in_session
    if name == "trace_artifact":
        return f"Tracing everything that touched {_clip(args.get('artifact', ''), 100)}"
    if name == "get_playbook":
        return f"Reading the response playbook for {str(args.get('kind', '')).replace('_', ' ')}"
    if name == "submit_report":
        return "Writing the incident report"
    return f"{name}({_clip(str(args), 120)})"


# What each listing tool returns, and how one record starts. A record can span several lines.
_RECORDS = {
    "list_sessions": ("session", r"session \d+:"),
    "list_findings": ("finding", r"\[[a-z]+\]"),
    "search_events": ("matching event", r"\[e\d+\]"),
    "get_timeline": ("event", r"\[e\d+\]"),
    "list_decisions": ("decision", r"\[d\d+\]"),
}


def describe_result(name: str, out: str) -> str:
    """One line on what a tool returned, so the log shows evidence, not just intent."""
    text = (out or "").strip()
    if not text:
        return "nothing returned"
    first = text.splitlines()[0]
    if text.startswith(("No ", "Error")) and "\n" not in text:
        return _clip(first, 160)
    if name == "get_event":
        return _clip(first, 160)
    noun, start = _RECORDS.get(name, ("line", ""))
    count = len(re.findall(rf"^{start}", text, re.MULTILINE))
    return f"{count} {noun}{'' if count == 1 else 's'}; first: {_clip(first, 120)}"


def _clip(s: str, n: int) -> str:
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[: n - 1] + "…"
