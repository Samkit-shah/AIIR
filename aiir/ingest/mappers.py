"""Map each telemetry source into the normalized Event model.

Sources:
  * Claude Platform API tracing (spans named ``anthropic.*``)
  * Claude Code OpenTelemetry events (log records) and beta spans (``claude_code.*``)
  * Claude Code session transcripts (``~/.claude/projects/**.jsonl``)
  * claude.ai data export (``conversations.json``)
  * AIIR generic JSONL (one normalized event per line), for any other agent framework
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable
from typing import Any

from .. import models as m
from ..models import Event, ParsedBatch

PLATFORM = "claude_platform_otel"
CLAUDE_CODE_OTEL = "claude_code_otel"
CLAUDE_CODE_TRANSCRIPT = "claude_code_transcript"
CLAUDE_AI_EXPORT = "claude_ai_export"
GENERIC = "aiir_jsonl"


def _text(value: Any) -> str | None:
    """Text for an event. Long text is cut when it is saved, after redaction, so no secret is cut in half."""
    if value is None or isinstance(value, str):
        return value
    return json.dumps(value, default=str)


def _hash(*parts: Any) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(json.dumps(p, sort_keys=True, default=str).encode())
        h.update(b"\x00")
    return h.hexdigest()[:24]


def _maybe_json(value: Any) -> Any:
    if isinstance(value, str) and value[:1] in "[{":
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def _parts_text(parts: Iterable[dict[str, Any]], kinds: tuple[str, ...] = ("text",)) -> str:
    out = []
    for p in parts or []:
        if isinstance(p, dict) and p.get("type") in kinds:
            out.append(str(p.get("content") or p.get("text") or ""))
    return "\n".join(x for x in out if x)


# ---------------------------------------------------------------------------
# Claude Platform API tracing
# ---------------------------------------------------------------------------

SessionResolver = Callable[[str | None], str | None]


def map_platform_spans(spans: list[dict[str, Any]], resolve_trace: SessionResolver | None = None) -> ParsedBatch:
    batch = ParsedBatch()
    # First pass: which session does each trace belong to, and which agent runs each span tree?
    trace_session: dict[str, str] = {}
    span_agent: dict[str, str] = {}
    for sp in spans:
        a = sp["attributes"]
        key = a.get("anthropic.session.id") or a.get("gen_ai.conversation.id")
        if key and sp.get("trace_id"):
            trace_session.setdefault(sp["trace_id"], str(key))
        if a.get("gen_ai.agent.name") and sp.get("span_id"):
            span_agent[sp["span_id"]] = a["gen_ai.agent.name"]

    by_id = {sp["span_id"]: sp for sp in spans if sp.get("span_id")}
    has_model_request = any(sp["name"] == "anthropic.model_request" for sp in spans)

    def agent_for(sp: dict[str, Any]) -> str | None:
        cur: dict[str, Any] | None = sp
        for _ in range(20):
            if cur is None:
                return None
            if cur.get("span_id") in span_agent:
                return span_agent[cur["span_id"]]
            cur = by_id.get(cur.get("parent_span_id") or "")
        return None

    for sp in spans:
        a = sp["attributes"]
        name = sp["name"] or ""
        trace_id = sp.get("trace_id")
        key = (
            a.get("anthropic.session.id")
            or a.get("gen_ai.conversation.id")
            or trace_session.get(trace_id or "")
            or (resolve_trace(trace_id) if resolve_trace else None)
            or f"trace:{trace_id}"
        )
        key = str(key)
        ts = sp.get("start") or sp.get("end") or ""
        user = a.get("user.id")
        agent = agent_for(sp)
        common: dict[str, Any] = {"session_key": key, "source": PLATFORM, "trace_id": trace_id, "span_id": sp.get("span_id"),
                      "parent_span_id": sp.get("parent_span_id"), "agent": agent}
        title = a.get("gen_ai.agent.name") or a.get("gen_ai.request.model")

        def add(ev: Event, title: Any = title, user: Any = user) -> None:
            batch.add(ev, title=title, user=user)

        if name.startswith("anthropic.session.turn"):
            add(Event(ts=ts, kind=m.SUBAGENT, actor="system", name=a.get("gen_ai.agent.name") or "turn",
                      text=f"Agent turn ({a.get('anthropic.session.turn.stop_reason') or 'running'})",
                      data={k: v for k, v in a.items() if not k.startswith("gen_ai.input")},
                      ref=f"span:{sp.get('span_id')}", **common))
        elif name in ("anthropic.messages.create", "anthropic.model_request", "anthropic.chat.completions.create"):
            inputs = _maybe_json(a.get("gen_ai.input.messages"))
            outputs = _maybe_json(a.get("gen_ai.output.messages"))
            if isinstance(inputs, list):
                # The latest user turn in the request is what prompted this call.
                for msg in reversed(inputs):
                    if isinstance(msg, dict) and msg.get("role") == "user":
                        text = _parts_text(msg.get("parts", []))
                        if text:
                            add(Event(ts=ts, kind=m.USER_PROMPT, actor="human", text=_text(text),
                                      ref="prompt:" + _hash(key, text), **common))
                        break
            if isinstance(outputs, list):
                for msg in outputs:
                    parts = msg.get("parts", []) if isinstance(msg, dict) else []
                    reasoning = _parts_text(parts, ("reasoning",))
                    if reasoning:
                        add(Event(ts=sp.get("end") or ts, kind=m.REASONING, text=_text(reasoning),
                                  ref="reason:" + _hash(key, reasoning), **common))
                    text = _parts_text(parts)
                    if text:
                        add(Event(ts=sp.get("end") or ts, kind=m.ASSISTANT_MESSAGE, text=_text(text),
                                  ref="say:" + _hash(key, text), **common))
            if name != "anthropic.messages.create" or not has_model_request:
                add(Event(ts=ts, kind=m.MODEL_REQUEST, actor="system", name=a.get("gen_ai.request.model"),
                          text=f"{a.get('gen_ai.request.model', 'model')} -> {a.get('anthropic.message.stop_reason', '')}",
                          data={k: v for k, v in a.items() if k.startswith(("gen_ai.usage", "gen_ai.request.model",
                                                                            "anthropic.message", "gen_ai.response"))},
                          ref=f"span:{sp.get('span_id')}", **common))
        elif name.startswith(("anthropic.tool_use", "anthropic.mcp_tool_use", "anthropic.custom_tool_use")):
            tool = a.get("gen_ai.tool.name") or name.split(" ", 1)[-1]
            args = _maybe_json(a.get("gen_ai.tool.call.arguments"))
            perm = a.get("anthropic.tool.evaluated_permission")
            data = {
                "arguments": args,
                "call_id": a.get("gen_ai.tool.call.id"),
                "mcp_server": a.get("anthropic.mcp.server.name"),
                "toolset": a.get("anthropic.toolset.name"),
                "permission": perm,
                "tool_kind": name.split(" ", 1)[0].replace("anthropic.", ""),
            }
            add(Event(ts=ts, kind=m.TOOL_CALL, name=tool, text=_text(args) if args is not None else None,
                      data={k: v for k, v in data.items() if v is not None}, ref=f"span:{sp.get('span_id')}", **common))
            if perm:
                add(Event(ts=ts, kind=m.PERMISSION, actor="system", name=tool,
                          text=f"Permission policy evaluated '{perm}' for {tool}",
                          data={"decision": perm, "source": "policy"}, ref=f"perm:{sp.get('span_id')}", **common))
            result = a.get("anthropic.tool_result.content")
            err = a.get("error.type")
            if result is not None or err:
                add(Event(ts=sp.get("end") or ts, kind=m.TOOL_RESULT, actor="tool", name=tool,
                          text=_text(_maybe_json(result)) if result is not None else None,
                          data={"error": err, "status": sp.get("status")}, ref=f"result:{sp.get('span_id')}", **common))
        elif name == "anthropic.compaction":
            add(Event(ts=ts, kind=m.SYSTEM, actor="system", name="compaction", text="Context compacted",
                      ref=f"span:{sp.get('span_id')}", **common))
        elif a.get("error.type"):
            add(Event(ts=ts, kind=m.ERROR, actor="system", name=name, text=str(a.get("error.type")),
                      data={"status": sp.get("status")}, ref=f"span:{sp.get('span_id')}", **common))
    return batch


# ---------------------------------------------------------------------------
# Claude Code OpenTelemetry (events + beta spans)
# ---------------------------------------------------------------------------

def _cc_session(a: dict[str, Any], resource: dict[str, Any]) -> str:
    return str(a.get("session.id") or resource.get("session.id") or "claude-code-unknown")


def _cc_user(a: dict[str, Any], resource: dict[str, Any]) -> str | None:
    return a.get("user.email") or a.get("user.account_uuid") or a.get("user.id") or resource.get("user.id")


def map_claude_code_logs(records: list[dict[str, Any]]) -> ParsedBatch:
    batch = ParsedBatch()
    for r in records:
        a = r["attributes"]
        res = r.get("resource", {})
        name = str(a.get("event.name") or r.get("body") or "")
        name = name.removeprefix("claude_code.")
        key = _cc_session(a, res)
        ts = a.get("event.timestamp") or r.get("time") or ""
        agent = a.get("agent_id") or a.get("agent.name")
        ref = f"log:{a.get('event.sequence') or ''}:{a.get('prompt.id') or ''}:{name}:{a.get('tool_use_id') or ''}:{ts}"
        common: dict[str, Any] = {"session_key": key, "source": CLAUDE_CODE_OTEL, "agent": agent, "trace_id": r.get("trace_id"),
                      "span_id": r.get("span_id"), "ref": ref}
        user = _cc_user(a, res)
        params = _maybe_json(a.get("tool_parameters") or a.get("tool_input"))

        ev: Event | None = None
        if name == "user_prompt":
            text = a.get("prompt") or a.get("prompt_text")
            if not text or text == "<REDACTED>":
                text = f"[prompt redacted, {a.get('prompt_length', '?')} chars; set OTEL_LOG_USER_PROMPTS=1]"
            ev = Event(ts=ts, kind=m.USER_PROMPT, actor="human", text=_text(text),
                       data={"prompt_id": a.get("prompt.id")}, **common)
        elif name == "assistant_response":
            text = a.get("response")
            if not text or text == "<REDACTED>":
                text = f"[response redacted, {a.get('response_length', '?')} chars; set OTEL_LOG_ASSISTANT_RESPONSES=1]"
            ev = Event(ts=ts, kind=m.ASSISTANT_MESSAGE, name=a.get("model"), text=_text(text), **common)
        elif name == "tool_result":
            ev = Event(ts=ts, kind=m.TOOL_CALL, name=a.get("tool_name"),
                       text=_text(params) if params else None,
                       data={"arguments": params, "success": a.get("success"), "error": a.get("error"),
                             "duration_ms": a.get("duration_ms"), "decision_source": a.get("decision_source"),
                             "tool_use_id": a.get("tool_use_id")}, **common)
        elif name == "tool_decision":
            source = str(a.get("source") or "")
            ev = Event(ts=ts, kind=m.PERMISSION, actor="human" if source.startswith("user") else "system",
                       name=a.get("tool_name"),
                       text=f"{a.get('decision')} {a.get('tool_name')} (source: {source or 'unknown'})",
                       data={"decision": a.get("decision"), "source": source, "permission_mode": a.get("permission_mode"),
                             "arguments": params, "tool_use_id": a.get("tool_use_id")}, **common)
        elif name == "api_request":
            ev = Event(ts=ts, kind=m.MODEL_REQUEST, actor="system", name=a.get("model"),
                       text=f"{a.get('model')} in={a.get('input_tokens')} out={a.get('output_tokens')} cost=${a.get('cost_usd')}",
                       data={k: a.get(k) for k in ("model", "input_tokens", "output_tokens", "cost_usd", "duration_ms")}, **common)
        elif name in ("api_error", "api_refusal"):
            ev = Event(ts=ts, kind=m.ERROR, actor="system", name=name, text=_text(a.get("error") or a.get("category")),
                       data={"status_code": a.get("status_code")}, **common)
        elif name == "subagent_completed":
            ev = Event(ts=ts, kind=m.SUBAGENT, actor="system", name=agent or "subagent", text="Subagent completed",
                       data=dict(a), **common)
        elif name == "api_response_body":
            body = _maybe_json(a.get("body") or r.get("body"))
            if isinstance(body, dict):
                for block in body.get("content", []) or []:
                    if block.get("type") == "text" and block.get("text"):
                        batch.add(Event(ts=ts, kind=m.ASSISTANT_MESSAGE, text=_text(block["text"]),
                                        **{**common, "ref": "say:" + _hash(key, block["text"])}), user=user)
        elif name in ("permission_mode_changed", "mcp_server_connection"):
            ev = Event(ts=ts, kind=m.SYSTEM, actor="system", name=name, text=_text({k: v for k, v in a.items()
                                                                                        if not k.startswith(("user.", "organization"))}),
                       **common)
        if ev:
            batch.add(ev, user=user)
    return batch


def map_claude_code_spans(spans: list[dict[str, Any]]) -> ParsedBatch:
    batch = ParsedBatch()
    for sp in spans:
        a = sp["attributes"]
        res = sp.get("resource", {})
        key = _cc_session(a, res)
        ts = sp.get("start") or ""
        common: dict[str, Any] = {"session_key": key, "source": CLAUDE_CODE_OTEL, "agent": a.get("agent_id"),
                  "trace_id": sp.get("trace_id"),
                      "span_id": sp.get("span_id"), "parent_span_id": sp.get("parent_span_id")}
        user = _cc_user(a, res)
        name = sp["name"]
        if name == "claude_code.interaction":
            text = a.get("user_prompt")
            if text and text != "<REDACTED>":
                batch.add(Event(ts=ts, kind=m.USER_PROMPT, actor="human", text=_text(text),
                                ref=f"span:{sp['span_id']}", **common), user=user)
        elif name == "claude_code.llm_request":
            out = a.get("response.model_output")
            if out:
                batch.add(Event(ts=sp.get("end") or ts, kind=m.ASSISTANT_MESSAGE, name=a.get("model"), text=_text(out),
                                ref=f"say:{sp['span_id']}", **common), user=user)
        elif name == "claude_code.tool":
            tool_input = _maybe_json(a.get("tool_input")) or a.get("full_command") or a.get("file_path")
            batch.add(Event(ts=ts, kind=m.TOOL_CALL, name=a.get("tool_name"), text=_text(tool_input) if tool_input else None,
                            data={"arguments": tool_input, "file_path": a.get("file_path"),
                                  "subagent_type": a.get("subagent_type")}, ref=f"span:{sp['span_id']}", **common), user=user)
            for e in sp.get("events", []):
                if e.get("name") == "tool.output":
                    ea = e["attributes"]
                    batch.add(Event(ts=e.get("time") or ts, kind=m.TOOL_RESULT, actor="tool", name=a.get("tool_name"),
                                    text=_text(ea.get("output") or ea.get("content") or ea.get("diff")),
                                    data={"file_path": ea.get("file_path"), "bash_command": ea.get("bash_command")},
                                    ref=f"out:{sp['span_id']}", **common), user=user)
        elif name == "claude_code.tool.blocked_on_user":
            batch.add(Event(ts=ts, kind=m.PERMISSION, actor="human", name=a.get("tool_name"),
                            text=f"User {a.get('decision')} (source: {a.get('source')})",
                            data={"decision": a.get("decision"), "source": a.get("source")},
                            ref=f"span:{sp['span_id']}", **common), user=user)
    return batch


def map_spans(spans: list[dict[str, Any]], resolve_trace: SessionResolver | None = None) -> ParsedBatch:
    cc = [s for s in spans if s["name"].startswith("claude_code.")]
    other = [s for s in spans if not s["name"].startswith("claude_code.")]
    batch = map_platform_spans(other, resolve_trace)
    batch.extend(map_claude_code_spans(cc))
    return batch


# ---------------------------------------------------------------------------
# Claude Code transcripts (~/.claude/projects/<project>/<session>.jsonl)
# ---------------------------------------------------------------------------

def _block_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = []
        for b in content:
            if isinstance(b, dict):
                if b.get("type") == "text":
                    out.append(b.get("text", ""))
                elif b.get("type") == "tool_result":
                    out.append(_block_text(b.get("content")))
            elif isinstance(b, str):
                out.append(b)
        return "\n".join(out)
    return "" if content is None else str(content)


def map_claude_code_transcript(lines: list[dict[str, Any]], fallback_session: str = "claude-code-session") -> ParsedBatch:
    batch = ParsedBatch()
    title = None
    for line in lines:
        if line.get("type") == "summary" and line.get("summary"):
            title = line["summary"]
    tool_names: dict[str, str] = {}
    for i, line in enumerate(lines):
        typ = line.get("type")
        msg = line.get("message") or {}
        key = str(line.get("sessionId") or fallback_session)
        ts = line.get("timestamp") or ""
        sidechain = bool(line.get("isSidechain"))
        agent = line.get("agentName") or line.get("agentId") or ("subagent" if sidechain else "main")
        base_ref = line.get("uuid") or f"line{i}"
        common: dict[str, Any] = {"session_key": key, "source": CLAUDE_CODE_TRANSCRIPT, "agent": agent}
        extra = {k: line[k] for k in ("cwd", "gitBranch", "parentUuid") if line.get(k)}
        content = msg.get("content")
        if typ == "user":
            if isinstance(content, list) and any(isinstance(b, dict) and b.get("type") == "tool_result" for b in content):
                for j, b in enumerate(content):
                    if isinstance(b, dict) and b.get("type") == "tool_result":
                        tname = tool_names.get(b.get("tool_use_id", ""))
                        batch.add(Event(ts=ts, kind=m.TOOL_RESULT, actor="tool", name=tname,
                                        text=_text(_block_text(b.get("content"))),
                                        data={"tool_use_id": b.get("tool_use_id"), "is_error": b.get("is_error", False), **extra},
                                        ref=f"{base_ref}:{j}", **common), title=title)
            else:
                text = _block_text(content)
                if not text.strip():
                    continue
                # Prompts written by a parent agent to a subagent are agent decisions, not human input.
                actor = "agent" if sidechain else "human"
                batch.add(Event(ts=ts, kind=m.USER_PROMPT, actor=actor, text=_text(text),
                                data={"to_agent": agent, **extra}, ref=base_ref, **common),
                          title=title or (text[:80] if actor == "human" else None))
        elif typ == "assistant":
            blocks = content if isinstance(content, list) else [{"type": "text", "text": _block_text(content)}]
            for j, b in enumerate(blocks):
                if not isinstance(b, dict):
                    continue
                bt = b.get("type")
                ref = f"{base_ref}:{j}"
                if bt == "text" and b.get("text", "").strip():
                    batch.add(Event(ts=ts, kind=m.ASSISTANT_MESSAGE, name=msg.get("model"), text=_text(b["text"]),
                                    data=extra, ref=ref, **common), title=title)
                elif bt == "thinking" and b.get("thinking", "").strip():
                    batch.add(Event(ts=ts, kind=m.REASONING, text=_text(b["thinking"]), ref=ref, **common), title=title)
                elif bt == "tool_use":
                    tool_names[b.get("id", "")] = b.get("name", "")
                    inp = b.get("input")
                    data = {"arguments": inp, "tool_use_id": b.get("id"), **extra}
                    if isinstance(inp, dict) and inp.get("file_path"):
                        data["file_path"] = inp["file_path"]
                    batch.add(Event(ts=ts, kind=m.TOOL_CALL, name=b.get("name"), text=_text(inp), data=data,
                                    ref=ref, **common), title=title)
        elif typ == "system" and line.get("content"):
            batch.add(Event(ts=ts, kind=m.SYSTEM, actor="system", text=_text(line.get("content")), ref=base_ref, **common),
                      title=title)
    return batch


# ---------------------------------------------------------------------------
# claude.ai data export (Settings > Privacy > Export data -> conversations.json)
# ---------------------------------------------------------------------------

def map_claude_ai_export(conversations: list[dict[str, Any]]) -> ParsedBatch:
    batch = ParsedBatch()
    for conv in conversations:
        key = "claude.ai:" + str(conv.get("uuid") or _hash(conv.get("name"), conv.get("created_at")))
        title = conv.get("name") or "claude.ai conversation"
        for i, cm in enumerate(conv.get("chat_messages", []) or []):
            ts = cm.get("created_at") or conv.get("created_at") or ""
            human = cm.get("sender") == "human"
            ref = str(cm.get("uuid") or f"{key}:{i}")
            blocks = cm.get("content") or []
            text = cm.get("text") or _block_text(blocks)
            if text.strip():
                batch.add(Event(session_key=key, ts=ts, kind=m.USER_PROMPT if human else m.ASSISTANT_MESSAGE,
                                actor="human" if human else "agent", source=CLAUDE_AI_EXPORT, text=_text(text), ref=ref),
                          title=title)
            for j, b in enumerate(blocks):
                if isinstance(b, dict) and b.get("type") == "tool_use":
                    batch.add(Event(session_key=key, ts=ts, kind=m.TOOL_CALL, source=CLAUDE_AI_EXPORT, name=b.get("name"),
                                    text=_text(b.get("input")), data={"arguments": b.get("input")}, ref=f"{ref}:t{j}"),
                              title=title)
    return batch


# ---------------------------------------------------------------------------
# AIIR generic JSONL
# ---------------------------------------------------------------------------

def map_generic(lines: list[dict[str, Any]]) -> ParsedBatch:
    batch = ParsedBatch()
    for i, ln in enumerate(lines):
        kind = ln.get("kind")
        if kind not in m.KINDS:
            continue
        key = str(ln.get("session") or "default")
        batch.add(
            Event(session_key=key, ts=str(ln.get("ts") or ""), kind=kind, source=ln.get("source") or GENERIC,
                  actor=ln.get("actor") or ("human" if kind == m.USER_PROMPT else "agent"), agent=ln.get("agent"),
                  name=ln.get("name"), text=_text(ln.get("text")), data=ln.get("data") or {},
                  ref=str(ln.get("id") or f"{key}:{i}:{_hash(ln)}")),
            title=ln.get("session_title"), user=ln.get("user"),
        )
    return batch
