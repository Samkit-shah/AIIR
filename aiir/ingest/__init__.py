"""Turn raw telemetry (OTLP requests or uploaded files) into stored events."""

from __future__ import annotations

import json
from typing import Any

from ..db import Store
from ..models import ParsedBatch
from . import mappers
from .otlp import OTLPDecodeError, decode_logs, decode_traces


class UnsupportedFormat(ValueError):
    pass


def _resolver(store: Store, project_id: int):
    def resolve(trace_id: str | None) -> str | None:
        if not trace_id:
            return None
        row = store._one(
            """SELECT s.session_key FROM events e JOIN sessions s ON s.id = e.session_id
               WHERE e.project_id = ? AND e.trace_id = ? AND s.session_key NOT LIKE 'trace:%' LIMIT 1""",
            (project_id, trace_id),
        )
        return row["session_key"] if row else None

    return resolve


def ingest_otlp_traces(store: Store, project_id: int, body: bytes, content_type: str | None = None,
                       content_encoding: str | None = None) -> dict[str, int]:
    spans = decode_traces(body, content_type, content_encoding)
    return store.save_batch(project_id, mappers.map_spans(spans, _resolver(store, project_id)))


def ingest_otlp_logs(store: Store, project_id: int, body: bytes, content_type: str | None = None,
                     content_encoding: str | None = None) -> dict[str, int]:
    records = decode_logs(body, content_type, content_encoding)
    return store.save_batch(project_id, mappers.map_claude_code_logs(records))


def _jsonl(text: str) -> list[dict[str, Any]]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def parse_file(content: bytes, filename: str = "upload") -> tuple[str, ParsedBatch]:
    """Detect the format of an uploaded file and parse it. Returns (format_name, batch)."""
    stem = filename.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        text = None

    if text is None or filename.endswith((".pb", ".bin", ".gz")):
        for name, fn in (("otlp_traces", decode_traces), ("otlp_logs", decode_logs)):
            try:
                decoded = fn(content)
            except OTLPDecodeError:
                continue
            if decoded:
                if name == "otlp_traces":
                    return name, mappers.map_spans(decoded)
                return name, mappers.map_claude_code_logs(decoded)
        raise UnsupportedFormat("Binary file is not an OTLP traces or logs export.")

    stripped = text.lstrip()
    whole: Any = None
    if stripped[:1] in "{[":
        try:
            whole = json.loads(stripped)
        except json.JSONDecodeError:
            whole = None

    if isinstance(whole, dict) and "resourceSpans" in whole:
        return "otlp_traces", mappers.map_spans(decode_traces(content, "application/json"))
    if isinstance(whole, dict) and "resourceLogs" in whole:
        return "otlp_logs", mappers.map_claude_code_logs(decode_logs(content, "application/json"))
    if isinstance(whole, list) and whole and isinstance(whole[0], dict) and "chat_messages" in whole[0]:
        return "claude_ai_export", mappers.map_claude_ai_export(whole)
    if isinstance(whole, dict) and "chat_messages" in whole:
        return "claude_ai_export", mappers.map_claude_ai_export([whole])

    lines = _jsonl(text)
    if not lines:
        raise UnsupportedFormat("Could not recognise the file. See the Connect page for supported formats.")
    # OTLP file exporter writes one export request per line.
    if all("resourceSpans" in ln or "resourceLogs" in ln for ln in lines):
        batch = ParsedBatch()
        for ln in lines:
            raw = json.dumps(ln).encode()
            if "resourceSpans" in ln:
                batch.extend(mappers.map_spans(decode_traces(raw, "application/json")))
            else:
                batch.extend(mappers.map_claude_code_logs(decode_logs(raw, "application/json")))
        return "otlp_jsonl", batch
    if any("message" in ln and ("sessionId" in ln or ln.get("type") in ("user", "assistant")) for ln in lines):
        return "claude_code_transcript", mappers.map_claude_code_transcript(lines, fallback_session=stem)
    if any("kind" in ln for ln in lines):
        return "aiir_jsonl", mappers.map_generic(lines)
    raise UnsupportedFormat("Could not recognise the JSONL format. See the Connect page for supported formats.")


def ingest_file(store: Store, project_id: int, content: bytes, filename: str = "upload") -> dict[str, Any]:
    fmt, batch = parse_file(content, filename)
    counts = store.save_batch(project_id, batch)
    return {"format": fmt, **counts}
