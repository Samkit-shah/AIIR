"""Decode OTLP trace and log export requests (protobuf or JSON) into plain dicts.

Senders use OTLP/HTTP with either protobuf or JSON. Both shapes are flattened here so the mappers never see protobuf.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import io
import json
import zlib
from datetime import UTC, datetime
from typing import Any

from google.protobuf.json_format import MessageToDict
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest


class OTLPDecodeError(ValueError):
    pass


MAX_DECOMPRESSED_BYTES = 200 * 1024 * 1024


def maybe_gunzip(body: bytes, content_encoding: str | None, limit: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    """Decompress gzip bodies, refusing ones that expand past ``limit`` (a few KB can hide gigabytes)."""
    if (content_encoding or "").lower() != "gzip" and body[:2] != b"\x1f\x8b":
        return body
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
            out = stream.read(limit + 1)
    except (OSError, EOFError, zlib.error) as exc:
        raise OTLPDecodeError(f"bad gzip body: {exc}") from exc
    if len(out) > limit:
        raise OTLPDecodeError(f"gzip body expands past {limit // (1024 * 1024)} MB")
    return out


def _is_json(body: bytes, content_type: str | None) -> bool:
    if content_type and "json" in content_type.lower():
        return True
    if content_type and "protobuf" in content_type.lower():
        return False  # protobuf bytes can look like the start of a JSON document
    return body.lstrip()[:1] in (b"{", b"[")


def _to_dict(body: bytes, content_type: str | None, message_cls: type) -> tuple[dict[str, Any], bool]:
    """Returns (dict, ids_are_base64)."""
    if _is_json(body, content_type):
        try:
            decoded = json.loads(body)
        except ValueError as exc:
            raise OTLPDecodeError(f"invalid OTLP JSON: {exc}") from exc
        if not isinstance(decoded, dict):
            raise OTLPDecodeError("invalid OTLP JSON: expected an object")
        return decoded, False
    msg = message_cls()
    try:
        msg.ParseFromString(body)
    except Exception as exc:  # protobuf raises DecodeError
        raise OTLPDecodeError(f"invalid OTLP protobuf: {exc}") from exc
    return MessageToDict(msg), True


def _id(value: str | None, b64: bool) -> str | None:
    """OTLP JSON uses hex ids; MessageToDict renders bytes as base64."""
    if not value:
        return None
    if b64:
        try:
            return binascii.hexlify(base64.b64decode(value)).decode()
        except (binascii.Error, ValueError):
            return value
    return value.lower()


def any_value(v: dict[str, Any] | None) -> Any:
    if not v:
        return None
    if "stringValue" in v:
        return v["stringValue"]
    if "boolValue" in v:
        return v["boolValue"]
    if "intValue" in v:
        try:
            return int(v["intValue"])
        except (TypeError, ValueError):
            return v["intValue"]
    if "doubleValue" in v:
        return v["doubleValue"]
    if "arrayValue" in v:
        return [any_value(x) for x in v["arrayValue"].get("values", [])]
    if "kvlistValue" in v:
        return attrs(v["kvlistValue"].get("values", []))
    if "bytesValue" in v:
        return v["bytesValue"]
    return None


def attrs(items: list[dict[str, Any]] | None) -> dict[str, Any]:
    return {a["key"]: any_value(a.get("value")) for a in (items or []) if "key" in a}


def nanos_to_iso(nanos: Any) -> str | None:
    if nanos in (None, "", 0, "0"):
        return None
    try:
        n = int(nanos)
    except (TypeError, ValueError):
        return None
    dt = datetime.fromtimestamp(n / 1e9, tz=UTC)
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def decode_traces(body: bytes, content_type: str | None = None, content_encoding: str | None = None) -> list[dict[str, Any]]:
    """Return flat span dicts: name, kind, ids, times, attributes, resource, scope, status, events."""
    raw, b64 = _to_dict(maybe_gunzip(body, content_encoding), content_type, ExportTraceServiceRequest)
    spans: list[dict[str, Any]] = []
    for rs in raw.get("resourceSpans", []) or []:
        resource = attrs((rs.get("resource") or {}).get("attributes"))
        for ss in rs.get("scopeSpans", []) or []:
            scope = (ss.get("scope") or {}).get("name")
            for sp in ss.get("spans", []) or []:
                status = sp.get("status") or {}
                spans.append(
                    {
                        "name": sp.get("name", ""),
                        "kind": sp.get("kind"),
                        "trace_id": _id(sp.get("traceId"), b64),
                        "span_id": _id(sp.get("spanId"), b64),
                        "parent_span_id": _id(sp.get("parentSpanId"), b64),
                        "start": nanos_to_iso(sp.get("startTimeUnixNano")),
                        "end": nanos_to_iso(sp.get("endTimeUnixNano")),
                        "attributes": attrs(sp.get("attributes")),
                        "events": [
                            {
                                "name": e.get("name"),
                                "time": nanos_to_iso(e.get("timeUnixNano")),
                                "attributes": attrs(e.get("attributes")),
                            }
                            for e in sp.get("events", []) or []
                        ],
                        "status": {"code": status.get("code"), "message": status.get("message")},
                        "resource": resource,
                        "scope": scope,
                    }
                )
    return spans


def decode_logs(body: bytes, content_type: str | None = None, content_encoding: str | None = None) -> list[dict[str, Any]]:
    """Return flat log-record dicts: event name, time, body, attributes, resource, ids."""
    raw, b64 = _to_dict(maybe_gunzip(body, content_encoding), content_type, ExportLogsServiceRequest)
    records: list[dict[str, Any]] = []
    for rl in raw.get("resourceLogs", []) or []:
        resource = attrs((rl.get("resource") or {}).get("attributes"))
        for sl in rl.get("scopeLogs", []) or []:
            scope = (sl.get("scope") or {}).get("name")
            for lr in sl.get("logRecords", []) or []:
                records.append(
                    {
                        "event_name": lr.get("eventName"),
                        "time": nanos_to_iso(lr.get("timeUnixNano")) or nanos_to_iso(lr.get("observedTimeUnixNano")),
                        "body": any_value(lr.get("body")),
                        "attributes": attrs(lr.get("attributes")),
                        "trace_id": _id(lr.get("traceId"), b64),
                        "span_id": _id(lr.get("spanId"), b64),
                        "resource": resource,
                        "scope": scope,
                    }
                )
    return records
