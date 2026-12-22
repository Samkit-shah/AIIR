"""Read agent telemetry from any tool that speaks OpenTelemetry.

Spans and events that follow the GenAI semantic conventions (``gen_ai.*``) are read by the standard.
Their content attributes are opt-in for the sender, so AIIR sees only what the sender chose to record.

Many tools send OTLP log events under names of their own. Those are read by the fields they carry
(a prompt, a tool name, a decision), never by vendor. An event that fits none of these is kept as a
system event when it belongs to a session, so nothing an investigator might need is dropped silently.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Any

from .. import models as m
from ..models import Event, ParsedBatch
from .normalize import SESSION_KEYS, TraceContext, as_text, digest, first, maybe_json, parts_text, service

OTEL = "opentelemetry"

INFERENCE = frozenset({"chat", "generate_content", "text_completion"})
# Operations with no evidence in them: vector maths, and spans the sender could not classify.
UNINFORMATIVE = frozenset({"", "unknown", "embeddings"})
AGENT_RUNS = frozenset({"invoke_agent", "invoke_workflow"})
CONTENT = (".messages", "system_instructions", "tool.definitions")
MODEL_DETAILS = ("gen_ai.usage", "gen_ai.request.model", "gen_ai.response", "gen_ai.provider")
# Message events from before the conventions moved messages into attributes. Widely used SDKs still send them.
MESSAGE_EVENTS = {"gen_ai.system.message": "system", "gen_ai.user.message": "user", "gen_ai.assistant.message": "assistant",
                  "gen_ai.tool.message": "tool", "gen_ai.choice": "assistant"}

PROMPT_FIELDS = ("prompt", "user_prompt")
RESPONSE_FIELDS = ("response", "agent_response", "assistant_response")
RESPONSE_EVENTS = ("agent_response", "assistant_response", "assistant_message")
TOOL_NAME_FIELDS = ("gen_ai.tool.name", "tool_name", "tool.name", "function_name")
CALL_ID_FIELDS = ("gen_ai.tool.call.id", "call_id", "tool_call_id", "tool_use_id")
ARGUMENT_FIELDS = ("gen_ai.tool.call.arguments", "arguments", "tool_input", "tool_parameters", "function_args")
RESULT_FIELDS = ("gen_ai.tool.call.result", "output", "result", "tool_output")
ERROR_FIELDS = ("error.message", "error", "error.type", "exception.message")
AGENT_FIELDS = ("gen_ai.agent.name", "agent_name", "agent.name", "agent_id")
USER_FIELDS = ("user.email", "user.id", "enduser.id", "user.account_id")
# One event per streamed chunk: transport noise that would bury the session.
STREAM_CHUNK = re.compile(r"(^|_)(sse|websocket|stream|delta|chunk)(_event)?$")
NOT_EVIDENCE = ("user.", "telemetry.")
DECISIONS = {"approved": "allow", "approve": "allow", "accepted": "accept", "denied": "deny", "rejected": "reject"}
REFUSED = ("deny", "reject")
# Call ids that restart every turn: very short ones, and ones that end in a counter such as "functions.bash:0".
REUSED_CALL_ID = re.compile(r".{0,11}|.*[^0-9A-Za-z]\d{1,4}", re.DOTALL)


def _call_ref(kind: str, call_id: Any, content: Any) -> str | None:
    """One ref for a tool call wherever it is reported. Ids that get reused are told apart by content."""
    if not call_id:
        return None
    return f"{kind}:{call_id}:{digest(content)}" if REUSED_CALL_ID.fullmatch(str(call_id)) else f"{kind}:{call_id}"


@dataclass
class _Writer:
    """Adds events for one span or log record, so each reader only states what is particular to its event."""

    batch: ParsedBatch
    session_key: str
    item: dict[str, Any]
    agent: str | None
    ts: str
    user: str | None = None
    prompted_by: str = "human"
    prompt_data: dict[str, Any] = field(default_factory=dict)
    tool_names: dict[str, str] = field(default_factory=dict)

    def add(self, kind: str, ref: str, *, ts: str | None = None, title: str | None = None, **fields: Any) -> None:
        for key in ("name", "text"):  # senders are not always careful with types
            fields[key] = as_text(fields.get(key))
        self.batch.add(Event(session_key=self.session_key, ts=ts or self.ts, kind=kind, source=OTEL, agent=self.agent, ref=ref,
                             trace_id=self.item.get("trace_id"), span_id=self.item.get("span_id"),
                             parent_span_id=self.item.get("parent_span_id"), **fields), title=as_text(title), user=self.user)

    # A request repeats the whole conversation so far. Refs made of the content, or of the tool call id,
    # let the store keep each message once however many requests it appears in.
    def prompt(self, text: str, ref: str | None = None, *, ts: str | None = None) -> None:
        self.add(m.USER_PROMPT, ref or "prompt:" + digest(self.session_key, text), ts=ts, actor=self.prompted_by, text=text,
                 data=self.prompt_data, title=text if self.prompted_by == "human" else None)

    def says(self, text: str, ref: str | None = None, **fields: Any) -> None:
        self.add(m.ASSISTANT_MESSAGE, ref or "say:" + digest(self.session_key, text), text=text, **fields)

    def tool_call(self, name: Any, arguments: Any, call_id: Any, ref: str, *, ts: str | None = None, **data: Any) -> None:
        if call_id and name:
            self.tool_names[str(call_id)] = str(name)
        arguments = maybe_json(arguments)
        details = {"arguments": arguments, "call_id": call_id, **data}
        self.add(m.TOOL_CALL, _call_ref("call", call_id, arguments) or ref, ts=ts, name=name, text=as_text(arguments),
                 data={k: v for k, v in details.items() if v is not None})

    def tool_result(self, name: Any, result: Any, call_id: Any, ref: str, *, ts: str | None = None, **data: Any) -> None:
        details = {"call_id": call_id, **data}
        result = maybe_json(result)
        self.add(m.TOOL_RESULT, _call_ref("result", call_id, result) or ref, ts=ts, actor="tool",
                 name=name or self.tool_names.get(str(call_id)), text=as_text(result),
                 data={k: v for k, v in details.items() if v is not None})

    def message(self, role: str, parts: list[dict[str, Any]], *, ts: str | None = None) -> None:
        reasoning, text = parts_text(parts, ("reasoning",)), parts_text(parts)
        if reasoning:
            self.add(m.REASONING, "reason:" + digest(self.session_key, reasoning), ts=ts, text=reasoning)
        if text and role == "user":
            self.prompt(text, ts=ts)
        elif text and role == "assistant":
            self.says(text, ts=ts)
        elif text and role in ("system", "developer"):
            self.instructions(text, ts=ts)
        for i, part in enumerate(parts):
            call_id = part.get("id")
            ref = digest(self.session_key, role, i, part)
            if part.get("type") == "tool_call":
                self.tool_call(part.get("name"), part.get("arguments"), call_id, "call:" + ref, ts=ts)
            elif part.get("type") == "tool_call_response":
                self.tool_result(None, first(part, "response", "result"), call_id, "result:" + ref, ts=ts)

    def instructions(self, text: str, *, ts: str | None = None) -> None:
        self.add(m.SYSTEM, "system:" + digest(self.session_key, text), ts=ts, actor="system", name="system_instructions", text=text)


# ---------------------------------------------------------------------------
# The GenAI conventions
# ---------------------------------------------------------------------------

def _dicts(value: Any) -> list[dict[str, Any]]:
    value = maybe_json(value)
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _parts(msg: dict[str, Any]) -> list[dict[str, Any]]:
    """The parts of a message, also when it holds plain ``content`` and ``tool_calls`` instead."""
    if msg.get("parts"):
        return _dicts(msg["parts"])
    content = msg.get("content")
    parts: list[dict[str, Any]] = [{"type": "text", "content": content}] if isinstance(content, str) else _dicts(content)
    for call in _dicts(msg.get("tool_calls")):
        function = call.get("function")
        function = function if isinstance(function, dict) else {}
        parts.append({"type": "tool_call", "id": call.get("id"), "name": function.get("name"), "arguments": function.get("arguments")})
    return parts


def _recorded_messages(w: _Writer, a: dict[str, Any], *, answered: str | None) -> None:
    """Messages held in attributes, on a span or on an inference event."""
    if text := parts_text(_dicts(a.get("gen_ai.system_instructions"))):
        w.instructions(text)
    for msg in _dicts(a.get("gen_ai.input.messages")):
        w.message(str(msg.get("role") or "user"), _parts(msg))
    for msg in _dicts(a.get("gen_ai.output.messages")):
        w.message("assistant", _parts(msg), ts=answered)


def _message_event(w: _Writer, role: str, body: Any) -> None:
    """One message as an event: ``{content, tool_calls}``, inside ``message`` for a model's answer."""
    body = maybe_json(body)
    if not isinstance(body, dict):
        return
    inner = maybe_json(body.get("message"))
    msg = inner if isinstance(inner, dict) else body
    content = msg.get("content")
    if role == "tool":
        if content is not None:
            w.message(role, [{"type": "tool_call_response", "id": msg.get("id"), "response": content}])
        return
    w.message(role, _parts(msg))


def _gen_ai_event(w: _Writer, name: str, record: dict[str, Any]) -> None:
    a = record["attributes"]
    if name in MESSAGE_EVENTS:
        _message_event(w, MESSAGE_EVENTS[name], record.get("body"))
    elif name.startswith("gen_ai.client."):
        _recorded_messages(w, a, answered=None)
        if error := first(a, *ERROR_FIELDS):
            w.add(m.ERROR, f"error:{digest(name, w.ts, a)}", actor="system", name=name, text=as_text(error))
    else:
        _event_by_fields(w, name, record, in_session=True)


def _operation(sp: dict[str, Any]) -> str:
    a = sp["attributes"]
    return str(a.get("gen_ai.operation.name") or ("execute_tool" if a.get("gen_ai.tool.name") else ""))


def _failure(sp: dict[str, Any]) -> str | None:
    status = sp.get("status") or {}
    failed = status.get("code") in (2, "STATUS_CODE_ERROR")
    return sp["attributes"].get("error.type") or ((status.get("message") or "error") if failed else None)


def _prompt_author(context: TraceContext, sp: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Who wrote the "user" message: a person, unless this agent was started by another agent or by a tool.

    Children are often exported before their parents. When the caller has not been seen, the event says so.
    """
    lineage = context.lineage(sp)
    agents = [s["attributes"].get("gen_ai.agent.name") for s in lineage if _operation(s) in AGENT_RUNS]
    named = [name for name in agents if name]
    if any(_operation(s) == "execute_tool" for s in lineage[1:]) or len(set(named)) > 1:
        return "agent", {}
    return "human", {"caller_not_seen": True} if lineage[-1].get("parent_span_id") else {}


def _gen_ai_span(w: _Writer, sp: dict[str, Any]) -> None:
    a, operation, ref = sp["attributes"], _operation(sp), f"span:{sp.get('span_id')}"
    error = _failure(sp)
    if operation == "execute_tool":
        call_id, tool, result = a.get("gen_ai.tool.call.id"), a.get("gen_ai.tool.name"), a.get("gen_ai.tool.call.result")
        w.tool_call(tool, a.get("gen_ai.tool.call.arguments"), call_id, ref, tool_kind=a.get("gen_ai.tool.type"))
        if result is not None or error:
            w.tool_result(tool, result, call_id, f"result:{sp.get('span_id')}", ts=sp.get("end"), error=error, status=sp.get("status"))
        return
    if operation in AGENT_RUNS:
        w.add(m.SUBAGENT, ref, actor="system", name=a.get("gen_ai.agent.name") or a.get("gen_ai.workflow.name") or "agent",
              text="Agent run", data={k: v for k, v in a.items() if not k.endswith(CONTENT)},
              title=a.get("gen_ai.agent.name"))
    elif operation in INFERENCE:
        model = first(a, "gen_ai.request.model", "gen_ai.response.model")
        w.add(m.MODEL_REQUEST, ref, actor="system", name=model, text=str(model or "model"),
              data={k: v for k, v in a.items() if k.startswith(MODEL_DETAILS)})
    elif operation not in UNINFORMATIVE:
        details = {k: v for k, v in a.items() if not k.endswith(CONTENT)}
        w.add(m.SYSTEM, ref, actor="system", name=operation, text=as_text(details), data=details)
    _recorded_messages(w, a, answered=sp.get("end"))
    if error:
        _span_error(w, sp)


def _span_error(w: _Writer, sp: dict[str, Any]) -> None:
    status = sp.get("status") or {}
    w.add(m.ERROR, f"error:{sp.get('span_id')}", actor="system", name=sp.get("name"),
          text=": ".join(str(x) for x in dict.fromkeys((_failure(sp), status.get("message"))) if x), data={"status": status})


def map_otel_spans(spans: Iterable[dict[str, Any]], context: TraceContext) -> ParsedBatch:
    """Spans of agent work. Other spans in the same trace, such as HTTP calls, only matter when they failed."""
    batch = ParsedBatch()
    tool_names: dict[str, str] = {}
    for sp in spans:
        a = sp["attributes"]
        prompted_by, prompt_data = _prompt_author(context, sp)
        w = _Writer(batch, context.session_key(sp), sp, agent=context.agent(sp) or service(sp), ts=sp.get("start") or sp.get("end") or "",
                    user=as_text(first(a, *USER_FIELDS)), prompted_by=prompted_by, prompt_data=prompt_data, tool_names=tool_names)
        if any(k.startswith("gen_ai.") for k in a):
            _gen_ai_span(w, sp)
        elif _failure(sp) and context.in_agent_session(sp):
            _span_error(w, sp)
        for event in sp.get("events", []):
            if str(event.get("name") or "").startswith("gen_ai."):
                _gen_ai_event(replace(w, ts=event.get("time") or w.ts), event["name"], {**event, "body": event["attributes"]})
    return batch


# ---------------------------------------------------------------------------
# Log events
# ---------------------------------------------------------------------------

def _event_by_fields(w: _Writer, name: str, record: dict[str, Any], in_session: bool) -> None:
    """An event under a name of the sender's own, recognised by what it carries. It can carry several things at once."""
    a, body = record["attributes"], record.get("body")
    kind = name.rsplit(".", 1)[-1]
    ref = f"log:{digest(name, w.ts, body, a)}"
    prompt, response, error = first(a, *PROMPT_FIELDS), first(a, *RESPONSE_FIELDS), first(a, *ERROR_FIELDS)
    if response is None and kind in RESPONSE_EVENTS:
        response = first(a, "message", "content", "text") or body

    if prompt is not None:
        if re.fullmatch(r"[\[<]redacted[\]>]", str(prompt).lower()):
            prompt = f"[prompt not recorded by the sender, {a.get('prompt_length', '?')} chars]"
            w.add(m.USER_PROMPT, ref, actor="human", text=prompt)
        else:
            w.prompt(as_text(prompt) or "", ref)
    if response is not None:
        w.says(as_text(response) or "", "say:" + ref, name=a.get("model"))
    if tool := first(a, *TOOL_NAME_FIELDS):
        _tool_event(w, tool, a, ref)
    elif error:
        w.add(m.ERROR, "error:" + ref, actor="system", name=name or None, text=as_text(error), data=_evidence(a))
    if tool or error or prompt is not None or response is not None:
        return

    details = _evidence(a)
    if a.get("model") and a.get("http.response.status_code") is not None:
        w.add(m.MODEL_REQUEST, ref, actor="system", name=a["model"], text=f"{a['model']} -> {a['http.response.status_code']}", data=details)
    elif in_session and not STREAM_CHUNK.search(kind) and (body or details):
        w.add(m.SYSTEM, ref, actor="system", name=name or None, text=as_text(body or details), data=details)


def _tool_event(w: _Writer, tool: Any, a: dict[str, Any], ref: str) -> None:
    """Approval, call and result of a tool, whichever of them this event reports."""
    call_id, arguments, result = first(a, *CALL_ID_FIELDS), first(a, *ARGUMENT_FIELDS), first(a, *RESULT_FIELDS)
    error, success = first(a, *ERROR_FIELDS), a.get("success")
    decision = a.get("decision")
    if decision:
        source, raw = str(a.get("source") or ""), str(decision).lower()
        verdict = DECISIONS.get(raw, raw)
        w.add(m.PERMISSION, "permission:" + ref, actor="human" if source.lower().startswith("user") else "system", name=tool,
              text=f"{raw} {tool} (source: {source or 'unknown'})",
              data={"decision": verdict, "source": source, "call_id": call_id, "arguments": maybe_json(arguments), "error": error})
        if verdict in REFUSED:
            return
    ran = result is not None or error is not None or success is not None
    if ran or not decision:  # a decision alone does not show that the tool ran
        w.tool_call(tool, arguments, call_id, ref, success=success, duration_ms=a.get("duration_ms"),
                    mcp_server=a.get("mcp_server") or None)
    if result is not None or error is not None:
        w.tool_result(tool, result, call_id, "result:" + ref, error=error, success=success)


def _evidence(a: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in a.items()
            if v not in (None, "") and k not in (*SESSION_KEYS, "event.name", "event.timestamp") and not k.startswith(NOT_EVIDENCE)}


def map_otel_logs(records: Iterable[dict[str, Any]], context: TraceContext) -> ParsedBatch:
    batch = ParsedBatch()
    tool_names: dict[str, str] = {}
    for r in records:
        a = r["attributes"]
        # Some SDKs fill the record's own event name with a source location, so the attribute wins.
        name = str(a.get("event.name") or r.get("event_name") or "")
        user = first(a, *USER_FIELDS) or first(r.get("resource", {}), *USER_FIELDS)
        w = _Writer(batch, context.session_key(r), r, agent=as_text(first(a, *AGENT_FIELDS)) or service(r),
                    ts=str(a.get("event.timestamp") or r.get("time") or ""), user=as_text(user), tool_names=tool_names)
        if name.startswith("gen_ai."):
            _gen_ai_event(w, name, r)
        else:
            _event_by_fields(w, name, r, context.in_agent_session(r))
    return batch
