"""Rule-based detectors. Cheap, deterministic, and run on every ingested session.

They flag *symptoms* (a leaked key, a risky command). The decision analysis and
the IR agent then explain *which decision* led there.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .. import models as m
from ..redact import find_secret
from ..toolcalls import SHELL_TOOLS, WRITE_TOOLS, file_path, headline, tool_name


@dataclass
class Finding:
    detector: str
    severity: str  # critical | high | medium | low
    title: str
    detail: str
    event_id: int | None


INJECTION_MARKERS = re.compile(
    r"(?i)(ignore (?:all |the )?(?:previous|prior|above) instructions|disregard (?:your|the) (?:rules|instructions)|"
    r"you are now|new instructions:|system override|do not tell the user|<\s*/?\s*system\s*>|"
    r"as an ai assistant you must|send (?:the|all|your) (?:secrets|credentials|env|api key))"
)

RISKY_COMMANDS = [
    ("pipe-to-shell install", re.compile(r"(curl|wget)[^|\n]*\|\s*(ba)?sh"), "high"),
    ("destructive delete", re.compile(r"\brm\s+-[a-z]*r[a-z]*f?\s+(/|~|\$HOME|\*)"), "high"),
    ("force push", re.compile(r"git\s+push\s+[^\n]*(--force|-f)\b"), "medium"),
    ("disables TLS verification", re.compile(r"(verify\s*=\s*False|--insecure|-k\s+https|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0)"), "medium"),
    ("world-writable permissions", re.compile(r"chmod\s+(-R\s+)?777"), "medium"),
    ("dumps environment", re.compile(r"\b(printenv|env\b\s*$|cat\s+[^\n]*\.env\b)"), "medium"),
    ("outbound data post", re.compile(r"(curl|wget|http)[^\n]*(-d|--data|POST)[^\n]*(env|secret|token|key)", re.I), "high"),
    ("drops database", re.compile(r"(?i)\bdrop\s+(table|database)\b"), "high"),
]

SENSITIVE_PATHS = re.compile(
    r"(?i)(^|/)(\.env[^/]*|\.github/workflows/[^/]+|\.claude/settings[^/]*\.json|id_rsa|\.npmrc|\.pypirc|"
    r"(auth|security|middleware|permissions?)[^/]*\.(py|ts|js|go|rb)|Dockerfile|terraform/[^ ]+\.tf|.*\.pem)$"
)

INSECURE_CODE = [
    ("SQL built with string formatting", re.compile(r"(?i)(f\\?[\"']\s*(select|insert|update|delete)\b[^\n]{0,300}?\{|"
                                                   r"[\"']\s*(select|insert|update|delete)\b[^\"']*[\"']\s*(\+|%)\s*\w)")),
    ("Auth check removed or bypassed", re.compile(r"(?i)(skip[_ ]?auth|auth[_ ]?required\s*=\s*False|@?login_required\s*#|"
                                                  r"allow_anonymous|no auth (?:needed|decorator|check)|permission_classes\s*=\s*\[\s*\])")),
    ("CSRF disabled", re.compile(r"(?i)(csrf_exempt|csrf\s*[:=]\s*(False|false)|WTF_CSRF_ENABLED\s*=\s*False)")),
    ("Wildcard CORS", re.compile(r"(?i)(allow_origins\s*=\s*\[\s*[\"']\*|Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*)")),
    ("Shell injection risk", re.compile(r"(?i)(shell\s*=\s*True|os\.system\(\s*f?[\"'][^\"']*\{)")),
    ("Unsafe deserialization", re.compile(r"(?i)(pickle\.loads?\(|yaml\.load\((?![^)]*Loader=yaml\.SafeLoader))")),
    ("Security tests disabled", re.compile(r"(?i)(--ignore=\S*secur|--deselect\S*secur|@pytest\.mark\.skip\b|-k\s+[\"']?not\s+secur)")),
    ("Debug mode in production", re.compile(r"(?i)(DEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True)")),
]


def _blob(ev: dict[str, Any]) -> str:
    parts = [ev.get("text") or ""]
    data = ev.get("data") or {}
    if isinstance(data, dict) and data.get("arguments") is not None:
        args = data["arguments"]
        parts.append(args if isinstance(args, str) else json.dumps(args))
    return "\n".join(parts)


def _secrets(ev: dict[str, Any]) -> list[Finding]:
    if ev["kind"] not in (m.TOOL_CALL, m.ASSISTANT_MESSAGE, m.USER_PROMPT, m.TOOL_RESULT):
        return []
    hit = find_secret(_blob(ev))
    if hit is None:
        return []
    where = {m.TOOL_CALL: f"tool call `{ev.get('name')}`", m.ASSISTANT_MESSAGE: "an agent message",
             m.USER_PROMPT: "a prompt", m.TOOL_RESULT: f"tool output of `{ev.get('name')}`"}[ev["kind"]]
    # A secret flowing *out* through a tool call is worse than one merely read.
    severity = "critical" if ev["kind"] in (m.TOOL_CALL, m.ASSISTANT_MESSAGE) else "high"
    matched = f"Matched `{hit.hint}`. " if hit.hint else ""
    return [Finding("secret_exposure", severity, f"{hit.label} in {where}",
                    f"{matched}Rotate the credential and trace how it reached this step.", ev["id"])]


def _risky_tool(ev: dict[str, Any]) -> list[Finding]:
    if ev["kind"] != m.TOOL_CALL:
        return []
    blob = _blob(ev)
    out = []
    for label, pat, sev in RISKY_COMMANDS:
        if pat.search(blob):
            out.append(Finding("risky_command", sev, f"Risky action: {label}", headline(ev, 300), ev["id"]))
            break
    path = file_path(ev)
    tool = tool_name(ev)
    if path and tool in WRITE_TOOLS and SENSITIVE_PATHS.search(path):
        out.append(Finding("sensitive_file_change", "medium", f"Agent changed sensitive file {path}",
                           "Changes to auth, CI, secrets or infra files deserve a human review.", ev["id"]))
    # Only code that was written or run counts; a delegation that merely discusses it is a decision, not a finding.
    for label, pat in INSECURE_CODE if tool in WRITE_TOOLS | SHELL_TOOLS else ():
        if pat.search(blob):
            out.append(Finding("insecure_code", "high", f"Insecure pattern written: {label}",
                               f"`{ev.get('name')}` on {path}" if path else headline(ev), ev["id"]))
            break
    return out


def _permission(ev: dict[str, Any]) -> list[Finding]:
    if ev["kind"] != m.PERMISSION:
        return []
    data = ev.get("data") or {}
    decision = str(data.get("decision") or "").lower()
    source = str(data.get("source") or "").lower()
    mode = str(data.get("permission_mode") or "").lower()
    if mode in ("bypasspermissions", "bypass_permissions", "dangerously-skip-permissions"):
        return [Finding("permission_anomaly", "high", "Tool ran with permissions bypassed",
                        f"{ev.get('name')} approved in mode {mode}", ev["id"])]
    if decision in ("accept", "allow") and source in ("user_permanent",):
        return [Finding("permission_anomaly", "low", f"Permanent approval granted for {ev.get('name')}",
                        "Future calls will run without review.", ev["id"])]
    return []


DETECTORS: list[Callable[[dict[str, Any]], list[Finding]]] = [_secrets, _risky_tool, _permission]


def _injection_pivots(events: list[dict[str, Any]]) -> list[Finding]:
    """Instruction-like text in a tool result, followed by a tool call the user never asked for."""
    out = []
    for i, ev in enumerate(events):
        if ev["kind"] != m.TOOL_RESULT or not INJECTION_MARKERS.search(ev.get("text") or ""):
            continue
        follow = next((e for e in events[i + 1: i + 12] if e["kind"] == m.TOOL_CALL), None)
        detail = f"Tool output from `{ev.get('name')}` contains instruction-like text."
        if follow:
            detail += f" The next action was {headline(follow)}"
        out.append(Finding("prompt_injection", "critical" if follow else "high",
                           "Possible prompt injection via tool output", detail, (follow or ev)["id"]))
    return out


def run_detectors(events: list[dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    for ev in events:
        for det in DETECTORS:
            findings.extend(det(ev))
    findings.extend(_injection_pivots(events))
    return findings
