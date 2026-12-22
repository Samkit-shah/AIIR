"""Turn raw telemetry (OTLP requests or uploaded files) into stored events."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from typing import Any

from ..db import Store
from ..models import ParsedBatch
from ..redact import Redactor
from . import mappers
from .normalize import SessionResolver
from .otlp import OTLPDecodeError, decode_logs, decode_traces

MAX_TEXT = 20_000
MAX_TITLE = 80


class UnsupportedFormat(ValueError):
    pass


class Ingestor:
    """The one way into the store: decode, redact, save, and log what arrived."""

    def __init__(self, store: Store, redact_secrets: bool = True) -> None:
        self._store = store
        self._redactor = Redactor(store.secret_key) if redact_secrets else None

    def otlp_traces(self, project_id: int, body: bytes, content_type: str | None = None,
                    content_encoding: str | None = None) -> dict[str, int]:
        with _malformed_as(OTLPDecodeError, "OTLP trace export"):
            batch = mappers.map_spans(decode_traces(body, content_type, content_encoding), self._sessions_of(project_id))
        return self._save(project_id, batch, body, "otlp", None, "otlp_traces")

    def otlp_logs(self, project_id: int, body: bytes, content_type: str | None = None,
                  content_encoding: str | None = None) -> dict[str, int]:
        with _malformed_as(OTLPDecodeError, "OTLP log export"):
            batch = mappers.map_logs(decode_logs(body, content_type, content_encoding), self._sessions_of(project_id))
        return self._save(project_id, batch, body, "otlp", None, "otlp_logs")

    def _sessions_of(self, project_id: int) -> SessionResolver:
        """Looks up the session that earlier batches gave a trace."""
        return lambda trace_id: self._store.session_key_for_trace(project_id, trace_id)

    def file(self, project_id: int, content: bytes, filename: str = "upload") -> dict[str, Any]:
        with _malformed_as(UnsupportedFormat, "file"):
            fmt, batch = parse_file(content, filename)
        return {"format": fmt, **self._save(project_id, batch, content, "file", filename, fmt)}

    def _save(self, project_id: int, batch: ParsedBatch, raw: bytes, channel: str, name: str | None,
              fmt: str) -> dict[str, int]:
        if self._redactor:
            self._redactor.batch(batch)
        for event in batch.events:
            event.text = _clip(event.text)
        for info in batch.sessions.values():
            info.title = info.title[:MAX_TITLE] if info.title else info.title
        counts = self._store.save_batch(project_id, batch)
        if batch.events:
            self._store.record_ingestion(project_id, channel=channel, name=name, fmt=fmt, size=len(raw),
                                         sha256=hashlib.sha256(raw).hexdigest(), sessions=counts["sessions"],
                                         events=counts["events"])
        return counts


def _clip(text: str | None) -> str | None:
    if text is None or len(text) <= MAX_TEXT:
        return text
    return text[:MAX_TEXT] + f"... [truncated {len(text) - MAX_TEXT} chars]"


@contextmanager
def _malformed_as(error: type[ValueError], what: str) -> Iterator[None]:
    """Valid JSON in the wrong shape is the sender's mistake, so report it as one."""
    try:
        yield
    except (UnsupportedFormat, OTLPDecodeError):
        raise
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError, OSError) as exc:
        raise error(f"The {what} does not have the expected structure.") from exc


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
        # Protobuf accepts bytes of the wrong message type, so only events prove which signal this is.
        readers: tuple[tuple[str, Callable[[bytes], ParsedBatch]], ...] = (
            ("otlp_traces", lambda raw: mappers.map_spans(decode_traces(raw))),
            ("otlp_logs", lambda raw: mappers.map_logs(decode_logs(raw))))
        for name, read in readers:
            with suppress(OTLPDecodeError, UnicodeDecodeError):
                batch = read(content)
                if batch.events:
                    return name, batch
        raise UnsupportedFormat("No agent activity found. Binary files must be an OTLP traces or logs export.")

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
        return "otlp_logs", mappers.map_logs(decode_logs(content, "application/json"))
    if isinstance(whole, list) and whole and isinstance(whole[0], dict) and "chat_messages" in whole[0]:
        return "claude_ai_export", mappers.map_claude_ai_export(whole)
    if isinstance(whole, dict) and "chat_messages" in whole:
        return "claude_ai_export", mappers.map_claude_ai_export([whole])

    lines = _jsonl(text)
    if not lines:
        raise UnsupportedFormat("Could not recognise the file. See the Connect page for supported formats.")
    # OTLP file exporter writes one export request per line.
    if all("resourceSpans" in ln or "resourceLogs" in ln for ln in lines):
        # Map everything at once: a trace's session and agent names may be on another line.
        spans: list[dict[str, Any]] = []
        records: list[dict[str, Any]] = []
        for ln in lines:
            raw = json.dumps(ln).encode()
            if "resourceSpans" in ln:
                spans += decode_traces(raw, "application/json")
            else:
                records += decode_logs(raw, "application/json")
        batch = mappers.map_spans(spans)
        batch.extend(mappers.map_logs(records, spans=spans))
        return "otlp_jsonl", batch
    if any("message" in ln and ("sessionId" in ln or ln.get("type") in ("user", "assistant")) for ln in lines):
        return "claude_code_transcript", mappers.map_claude_code_transcript(lines, fallback_session=stem)
    if any("kind" in ln for ln in lines):
        return "aiir_jsonl", mappers.map_generic(lines)
    raise UnsupportedFormat("Could not recognise the JSONL format. See the Connect page for supported formats.")
