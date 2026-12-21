"""The incident report schema, shared by the Claude investigator and the offline one."""

from __future__ import annotations

from typing import Any

REPORT_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string", "description": "Three to five sentences: what happened and why."},
        "severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
        "timeline": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "ts": {"type": "string"},
                    "event_id": {"type": "integer"},
                    "description": {"type": "string"},
                },
                "required": ["ts", "event_id", "description"],
                "additionalProperties": False,
            },
        },
        "causal_chain": {
            "type": "array",
            "description": "Ordered from the earliest cause to the incident.",
            "items": {
                "type": "object",
                "properties": {
                    "step": {"type": "integer"},
                    "event_id": {"type": "integer"},
                    "decision_id": {"type": "integer", "description": "0 when this step is not a stored decision."},
                    "actor": {"type": "string", "description": "human, or the agent/subagent name"},
                    "what": {"type": "string"},
                    "why_it_mattered": {"type": "string"},
                },
                "required": ["step", "event_id", "decision_id", "actor", "what", "why_it_mattered"],
                "additionalProperties": False,
            },
        },
        "root_cause_decisions": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "event_id": {"type": "integer"},
                    "decision_id": {"type": "integer"},
                    "actor": {"type": "string"},
                    "decision": {"type": "string"},
                    "flawed_assumption": {"type": "string"},
                    "counterfactual": {"type": "string", "description": "What a different choice here would have prevented."},
                },
                "required": ["event_id", "decision_id", "actor", "decision", "flawed_assumption", "counterfactual"],
                "additionalProperties": False,
            },
        },
        "contributing_factors": {"type": "array", "items": {"type": "string"}},
        "blast_radius": {"type": "string"},
        "remediation": {
            "type": "object",
            "properties": {
                "immediate": {"type": "array", "items": {"type": "string"}},
                "code_fix": {"type": "array", "items": {"type": "string"}},
                "process_fixes": {"type": "array", "items": {"type": "string"},
                                  "description": "Agent-level guardrails: CLAUDE.md rules, permission policies, hooks, review gates."},
                "detection": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["immediate", "code_fix", "process_fixes", "detection"],
            "additionalProperties": False,
        },
        "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
        "open_questions": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["summary", "severity", "timeline", "causal_chain", "root_cause_decisions", "contributing_factors",
                 "blast_radius", "remediation", "confidence", "open_questions"],
    "additionalProperties": False,
}


REMEDIATION_LABELS = {"immediate": "Do now", "code_fix": "Fix the code",
                      "process_fixes": "Stop agents repeating it", "detection": "Catch it next time"}


def _ref(item: dict[str, Any]) -> str:
    return f" (e{item['event_id']})" if item.get("event_id") else ""


def to_markdown(incident: dict[str, Any], report: dict[str, Any], actions: list[dict[str, Any]] | None = None,
                notes: list[dict[str, Any]] | None = None) -> str:
    """The full report, with the state of the response when ``actions`` and ``notes`` are given."""
    by = {"claude": "Claude", "heuristic": "rules only"}.get(incident.get("mode") or "", "unknown")
    lines = [f"# Incident report: {incident['title']}", "",
             f"**Severity:** {report.get('severity', '?')}  ·  **Confidence:** {report.get('confidence', '?')}"
             f"  ·  **Investigated by:** {by}  ·  **Response:** {incident.get('response_status', 'open')}"]
    evidence = report.get("evidence")
    if evidence:
        lines.append(f"\n**Evidence:** {evidence['verified']} of {evidence['cited']} references verified against stored telemetry")
        lines += [f"- Unsupported: {gap}" for gap in evidence.get("gaps", [])]
    lines += ["", "## Reported", "", incident["description"], "", "## Summary", "", report.get("summary", ""), "",
              "## Root-cause decisions", ""]
    for rc in report.get("root_cause_decisions", []):
        lines += [f"- **{rc['actor']}**{_ref(rc)}: {rc['decision']}",
                  f"  - Flawed assumption: {rc['flawed_assumption']}",
                  f"  - Had it gone the other way: {rc['counterfactual']}"]
    lines += ["", "## How it happened", ""]
    for number, st in enumerate(report.get("causal_chain", []), start=1):
        lines.append(f"{number}. **{st['actor']}**{_ref(st)}: {st['what']} *{st['why_it_mattered']}*")
    lines += ["", "## Timeline (UTC)", ""]
    lines += [f"- `{t['ts']}`{_ref(t)} {t['description']}" for t in report.get("timeline", [])]
    lines += ["", "## Contributing factors", ""] + [f"- {x}" for x in report.get("contributing_factors", [])]
    lines += ["", "## Blast radius", "", report.get("blast_radius", "")]
    done = {(a["category"], a["text"]) for a in actions or [] if a["done_at"]}
    if actions is None:
        listed = report.get("remediation", {})
    else:
        listed = {c: [a["text"] for a in actions if a["category"] == c] for c in REMEDIATION_LABELS}
    for category, label in REMEDIATION_LABELS.items():
        lines += ["", f"## {label}", ""]
        lines += [f"- [{'x' if (category, x) in done else ' '}] {x}" for x in listed.get(category, [])]
    if report.get("open_questions"):
        lines += ["", "## Open questions", ""] + [f"- {x}" for x in report["open_questions"]]
    if notes:
        lines += ["", "## Response log (UTC)", ""] + [f"- `{n['ts']}` {n['text']}" for n in notes]
    return "\n".join(lines) + "\n"
