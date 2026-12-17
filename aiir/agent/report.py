"""The incident report schema, shared by the Claude investigator and the offline one."""

from __future__ import annotations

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


def to_markdown(incident: dict, report: dict) -> str:
    lines = [f"# Incident report: {incident['title']}", "",
             f"**Severity:** {report.get('severity', '?')}  ·  **Confidence:** {report.get('confidence', '?')}"
             f"  ·  **Mode:** {incident.get('mode') or '?'}", "", "## Summary", "", report.get("summary", ""), ""]
    lines += ["## Root-cause decisions", ""]
    for rc in report.get("root_cause_decisions", []):
        lines += [f"- **{rc['actor']}** (event e{rc['event_id']}): {rc['decision']}",
                  f"  - Flawed assumption: {rc['flawed_assumption']}",
                  f"  - Counterfactual: {rc['counterfactual']}"]
    lines += ["", "## Causal chain", ""]
    for st in report.get("causal_chain", []):
        lines.append(f"{st['step']}. **{st['actor']}** (e{st['event_id']}): {st['what']} — {st['why_it_mattered']}")
    lines += ["", "## Timeline", ""]
    for t in report.get("timeline", []):
        lines.append(f"- `{t['ts']}` (e{t['event_id']}) {t['description']}")
    lines += ["", "## Contributing factors", ""] + [f"- {x}" for x in report.get("contributing_factors", [])]
    lines += ["", "## Blast radius", "", report.get("blast_radius", "")]
    rem = report.get("remediation", {})
    for key, label in (("immediate", "Immediate actions"), ("code_fix", "Code fixes"),
                       ("process_fixes", "Agent process fixes"), ("detection", "Detection")):
        lines += ["", f"## {label}", ""] + [f"- {x}" for x in rem.get(key, [])]
    if report.get("open_questions"):
        lines += ["", "## Open questions", ""] + [f"- {x}" for x in report["open_questions"]]
    return "\n".join(lines) + "\n"
