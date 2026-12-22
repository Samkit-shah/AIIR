"""The normalized event model every telemetry source is mapped into."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, get_args

# Event kinds. Every source is reduced to these so detectors and the IR agent
# work the same way over Claude API traces, Claude Code telemetry and transcripts.
USER_PROMPT = "user_prompt"
ASSISTANT_MESSAGE = "assistant_message"
REASONING = "reasoning"
TOOL_CALL = "tool_call"
TOOL_RESULT = "tool_result"
PERMISSION = "permission_decision"
MODEL_REQUEST = "model_request"
ERROR = "error"
SUBAGENT = "subagent"
SYSTEM = "system"

KINDS = (
    USER_PROMPT,
    ASSISTANT_MESSAGE,
    REASONING,
    TOOL_CALL,
    TOOL_RESULT,
    PERMISSION,
    MODEL_REQUEST,
    ERROR,
    SUBAGENT,
    SYSTEM,
)


Severity = Literal["critical", "high", "medium", "low"]
Risk = Literal["high", "medium", "low"]
FindingStatus = Literal["open", "acknowledged", "false_positive", "resolved"]
ResponseStatus = Literal["open", "contained", "resolved"]
SEVERITIES: tuple[str, ...] = get_args(Severity)  # most severe first
FINDING_STATUSES: tuple[str, ...] = get_args(FindingStatus)
RESPONSE_STATUSES: tuple[str, ...] = get_args(ResponseStatus)
ACTIVE_RUN_STATUSES = ("queued", "running")


@dataclass
class Event:
    """One thing that happened in an agent session."""

    session_key: str
    ts: str  # ISO 8601, UTC
    kind: str
    source: str  # e.g. claude_platform_otel, claude_code_otel, claude_code_transcript, opentelemetry
    actor: str = "agent"  # human | agent | tool | system
    agent: str | None = None  # agent / subagent name when known
    name: str | None = None  # tool name, span name, model, ...
    text: str | None = None  # human-readable content
    data: dict[str, Any] = field(default_factory=dict)
    trace_id: str | None = None
    span_id: str | None = None
    parent_span_id: str | None = None
    ref: str | None = None  # source-native id used for dedupe (span id, uuid, ...)


@dataclass
class SessionInfo:
    key: str
    source: str
    title: str | None = None
    user: str | None = None


@dataclass
class ParsedBatch:
    """What a parser hands back: sessions plus their events."""

    sessions: dict[str, SessionInfo] = field(default_factory=dict)
    events: list[Event] = field(default_factory=list)

    def add(self, event: Event, *, title: str | None = None, user: str | None = None) -> None:
        info = self.sessions.get(event.session_key)
        if info is None:
            info = SessionInfo(key=event.session_key, source=event.source, title=title, user=user)
            self.sessions[event.session_key] = info
        else:
            info.title = info.title or title
            info.user = info.user or user
        self.events.append(event)

    def extend(self, other: ParsedBatch) -> None:
        for key, info in other.sessions.items():
            known = self.sessions.setdefault(key, info)
            known.title = known.title or info.title
            known.user = known.user or info.user
        self.events.extend(other.events)
