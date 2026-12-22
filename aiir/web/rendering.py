"""Templates, display filters and paging."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape

from .. import __version__
from ..config import Settings
from ..toolcalls import readable

STATUS_LABELS = {
    "open": "Not investigated", "queued": "Queued", "running": "Investigating", "done": "Investigated",
    "failed": "Failed", "cancelled": "Cancelled",
}
FINDING_LABELS = {"open": "Open", "acknowledged": "Acknowledged", "false_positive": "False positive", "resolved": "Resolved"}
RESPONSE_LABELS = {"open": "Open", "contained": "Contained", "resolved": "Resolved"}
SOURCE_LABELS = {
    "claude_platform_otel": "Claude API", "claude_code_otel": "Claude Code live", "claude_code_transcript": "Claude Code transcript",
    "claude_ai_export": "claude.ai export", "opentelemetry": "OpenTelemetry", "aiir_jsonl": "AIIR JSONL",
    "otlp_traces": "OTLP traces", "otlp_logs": "OTLP logs",
    "otlp_jsonl": "OTLP JSONL",
}


def when(iso: str | None, style: str = "minute") -> Markup:
    """A <time> element. The server renders UTC; app.js rewrites it in the reader's time zone."""
    if not iso:
        return Markup("")
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return escape(iso[:19].replace("T", " "))
    text = {"minute": f"{dt:%b} {dt.day}, {dt:%H:%M}", "second": f"{dt:%b} {dt.day}, {dt:%H:%M:%S}", "clock": f"{dt:%H:%M:%S}"}[style]
    return Markup('<time datetime="{}" data-style="{}" title="{} UTC">{}</time>').format(iso, style, iso[:19].replace("T", " "), text)


def code_spans(text: str | None) -> Markup:
    """Escape text, then show `backticked` parts as code."""
    return Markup(re.sub(r"`([^`]+)`", r"<code>\1</code>", str(escape(text or ""))))  # noqa: S704 - escaped first


def mask(token: str) -> str:
    return token[:9] + "•" * 12


@dataclass(frozen=True)
class Pager:
    page: int
    size: int
    total: int

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.size

    @property
    def pages(self) -> int:
        return max(1, math.ceil(self.total / self.size))

    @property
    def first(self) -> int:
        return min(self.offset + 1, self.total)

    @property
    def last(self) -> int:
        return min(self.offset + self.size, self.total)


class Renderer:
    def __init__(self, settings: Settings, auth_enabled: bool) -> None:
        self._templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
        env = self._templates.env
        env.globals.update(version=__version__, llm_enabled=lambda: settings.llm_enabled, model=settings.anthropic_model,
                           auth_enabled=auth_enabled, status_labels=STATUS_LABELS, finding_labels=FINDING_LABELS,
                           response_labels=RESPONSE_LABELS)
        env.filters.update(when=when, code_spans=code_spans, mask=mask, readable=readable,
                           source=lambda s: SOURCE_LABELS.get(s, str(s).replace("_", " ")),
                           query=lambda params: urlencode({k: v for k, v in params.items() if v}))

    def page(self, request: Request, name: str, status_code: int = 200, **ctx: Any) -> HTMLResponse:
        return self._templates.TemplateResponse(request, name, ctx, status_code=status_code)
