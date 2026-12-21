"""Outbound alerts to one webhook (Slack incoming webhook or any JSON receiver)."""

from __future__ import annotations

import json
import logging
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from .config import Settings
from .models import SEVERITIES

log = logging.getLogger(__name__)
Send = Callable[[str, bytes], None]


def _post(url: str, body: bytes) -> None:
    request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "aiir"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=10):  # noqa: S310 - scheme checked when settings load
        pass


class Notifier:
    """Sends alerts. Does nothing without a webhook, and never raises into the caller."""

    def __init__(self, settings: Settings, send: Send = _post) -> None:
        self._url = settings.webhook_url
        self._base = settings.public_url
        self._threshold = SEVERITIES.index(settings.alert_severity)
        self._send = send

    def new_findings(self, project: dict[str, Any], findings: list[dict[str, Any]]) -> None:
        serious = [f for f in findings if SEVERITIES.index(f["severity"]) <= self._threshold]
        if not serious:
            return
        serious.sort(key=lambda f: SEVERITIES.index(f["severity"]))
        link = f"{self._base}/p/{project['id']}/findings"
        lines = [f"{len(serious)} new finding{'' if len(serious) == 1 else 's'} in {project['name']}"]
        lines += [f"• {f['severity'].capitalize()}: {f['title']}" for f in serious[:5]]
        if len(serious) > 5:
            lines.append(f"• and {len(serious) - 5} more")
        self._deliver("findings.new", "\n".join([*lines, link]),
                      {"project_id": project["id"], "url": link, "findings": [
                          {k: f[k] for k in ("session_id", "event_id", "detector", "severity", "title")} for f in serious]})

    def investigation_finished(self, incident: dict[str, Any]) -> None:
        link = f"{self._base}/p/{incident['project_id']}/incidents/{incident['id']}"
        report = incident.get("report") if incident["status"] == "done" else None
        if report:
            text = (f"Investigation finished: {incident['title']}\nSeverity {report['severity']}, "
                    f"confidence {report['confidence']}\n{link}")
        else:
            text = f"Investigation failed: {incident['title']}\n{incident.get('error') or ''}\n{link}"
        self._deliver("investigation.finished", text, {
            "project_id": incident["project_id"], "incident_id": incident["id"], "status": incident["status"],
            "severity": report["severity"] if report else None, "url": link})

    def _deliver(self, event: str, text: str, detail: dict[str, Any]) -> None:
        if not self._url:
            return
        # Slack documents only its own fields, so it gets the text and nothing else.
        payload = {"text": text} if urlsplit(self._url).hostname == "hooks.slack.com" else {"event": event, "text": text, **detail}
        try:
            self._send(self._url, json.dumps(payload).encode())
        except Exception as exc:  # an alert must not fail the work it reports on
            log.warning("webhook delivery failed for %s: %s", event, type(exc).__name__)
