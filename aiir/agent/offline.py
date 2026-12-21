"""A deterministic investigator for when no Anthropic credential is configured.

It is much weaker than the Claude investigator, but it follows the same method
(symptom -> artifacts -> earlier decisions) and fills the same report schema,
so the product, the demo and the tests all work offline.
"""

from __future__ import annotations

import re
from typing import Any

from ..db import Store
from ..playbooks import combined_remediation
from ..toolcalls import SHELL_TOOLS, WRITE_TOOLS, headline, tool_name
from .progress import Progress, silent

STOP = frozenset("""
    a an and are as at be by for from has have how in into is it its of on or that the this to was were with
    which who why what when where incident our we they their them via after before during there been being
    than then
""".split())  # noqa: SIM905
RISK_WEIGHT = {"high": 3, "medium": 1.5, "low": 0.5}


def search_terms(text: str) -> list[str]:
    tokens = re.findall(r"[A-Za-z0-9_./\-]{3,}", text)
    out = []
    for t in tokens:
        tl = t.lower().strip("./-")
        if tl and tl not in STOP and len(tl) >= 3:
            out.append(tl)
    return list(dict.fromkeys(out))


def _score(text: str, terms: list[str]) -> float:
    low = (text or "").lower()
    return sum((2.0 if ("/" in t or "_" in t or "." in t) else 1.0) for t in terms if t in low)


def investigate_offline(store: Store, project_id: int, incident: dict[str, Any],
                        progress: Progress | None = None) -> dict[str, Any]:
    say = progress or silent
    terms = search_terms(incident["title"] + " " + incident["description"])
    say("tool", "Pulling search terms from the incident: " + ", ".join(terms[:12]))
    events: list[dict[str, Any]] = []  # held in memory: scoring needs the whole project at once
    for s in store.list_sessions(project_id):
        events.extend(store.events_for_session(s["id"]))
    findings = store.findings_for_project(project_id)
    finding_events = {f["event_id"]: f for f in findings}
    say("result", f"{len(events)} events and {len(findings)} detector findings to search")
    say("tool", "Scoring every event against the incident to find the symptom")

    # 1. The symptom: the strongest-matching tool call (or finding) for the incident terms.
    scored = []
    for ev in events:
        blob = f"{ev.get('name') or ''} {ev.get('text') or ''} {ev.get('data')}"
        score = _score(blob, terms)
        if ev["kind"] == "tool_call":
            score *= 1.5
            if tool_name(ev) in WRITE_TOOLS | SHELL_TOOLS | {"http_post"}:
                score *= 1.5
        if ev["id"] in finding_events:
            score += 3
        if score > 0:
            scored.append((score, ev))
    if not scored:
        say("result", "No events match the incident description")
        return _empty_report(incident, "No events in this project match the incident description.")
    scored.sort(key=lambda x: (-x[0], x[1]["ts"]))
    symptom = scored[0][1]
    session_id = symptom["session_id"]
    session = store.get_session(session_id) or {}
    session_title = session.get("title") or f"session {session_id}"
    say("result", f"Closest match: e{symptom['id']} in session {session_id} "
                  f"({headline(symptom, 100)})")
    say("tool", "Walking back through earlier decisions that share its terms or artifacts")

    # 2. Candidate decisions: earlier decisions in the same project that share terms or artifacts.
    symptom_blob = f"{symptom.get('text') or ''} {symptom.get('data')}".lower()
    candidates = []
    nearby = {d["id"]: d for d in store.page_decisions(project_id, limit=1000)[0] + store.decisions_for_session(session_id)}
    for d in nearby.values():
        if d.get("ts") and symptom.get("ts") and d["ts"] > symptom["ts"]:
            continue
        text = " ".join([d["summary"], d.get("rationale") or "", " ".join(d.get("assumptions") or []),
                         " ".join(d.get("artifacts") or [])])
        score = _score(text, terms)
        if any(a.lower() in symptom_blob for a in d.get("artifacts") or [] if not a.startswith("$")):
            score += 3
        if d["session_id"] == session_id:
            score += 2
        else:
            score *= 0.3
        score *= RISK_WEIGHT.get(d["risk"], 1)
        if d.get("assumptions"):
            score += 1
        if score > 1:
            candidates.append((score, d))
    candidates.sort(key=lambda x: -x[0])
    same = [c for c in candidates if c[1]["session_id"] == session_id]
    candidates = same or candidates
    top = sorted([d for _, d in candidates[:6]], key=lambda d: (d.get("ts") or "", d["id"]))
    # Root cause: the earliest high-scoring decision that rests on an assumption, else the best one.
    best_score = candidates[0][0] if candidates else 0
    roots = [d for s, d in candidates if s >= best_score * 0.6 and d.get("assumptions")] or [d for _, d in candidates[:1]]
    roots = sorted(roots, key=lambda d: d.get("ts") or "")[:2]
    say("result", f"{len(candidates)} related decisions; root cause candidate: "
                  + (f"d{roots[0]['id']} \"{roots[0]['summary'][:100]}\"" if roots else "none"))

    def actor(d: dict[str, Any]) -> str:
        return "human" if d["actor"] == "human" else (d.get("agent") or "agent")

    chain = [{"step": i + 1, "event_id": d.get("event_id") or 0, "decision_id": d["id"], "actor": actor(d),
              "what": d["summary"],
              "why_it_mattered": ("Rests on: " + "; ".join(d["assumptions"])) if d.get("assumptions")
              else f"A {d['risk']}-risk {d.get('category') or 'general'} decision that later steps built on."}
             for i, d in enumerate(top)]
    chain.append({"step": len(chain) + 1, "event_id": symptom["id"], "decision_id": 0, "actor": symptom.get("agent") or symptom["actor"],
                  "what": headline(symptom),
                  "why_it_mattered": "This is where the incident's artifact was produced or exposed."})

    related_findings = [f for f in findings if f["session_id"] == session_id]
    severity = "high"
    if any(f["severity"] == "critical" for f in related_findings):
        severity = "critical"

    timeline = [{"ts": d.get("ts") or "", "event_id": d.get("event_id") or 0, "description": f"{actor(d)} decided: {d['summary']}"}
                for d in top]
    timeline.append({"ts": symptom["ts"], "event_id": symptom["id"], "description": "Symptom: " + headline(symptom)})
    ev_ts = {e["id"]: e["ts"] for e in events}
    timeline += [{"ts": ev_ts.get(f["event_id"], ""), "event_id": f["event_id"] or 0, "description": f"Finding: {f['title']}"}
                 for f in related_findings[:5]]

    root_items = [{"event_id": d.get("event_id") or 0, "decision_id": d["id"], "actor": actor(d), "decision": d["summary"],
                   "flawed_assumption": "; ".join(d.get("assumptions") or []) or "Not stated. Ask the session owner what this rested on.",
                   "counterfactual": "Had this assumption been checked (or the risky shortcut not taken), the later steps "
                                     "would not have produced the incident artifact."} for d in roots]
    remediation = combined_remediation(f["detector"] for f in related_findings if f["severity"] in ("critical", "high"))
    artifacts = sorted({a for d in top for a in (d.get("artifacts") or []) if not a.startswith("$")})
    remediation["code_fix"] = [f"Review and fix {a}" for a in artifacts[:5]] + remediation["code_fix"]
    cause = (f"The earliest related decision came from {actor(roots[0])}: \"{roots[0]['summary']}\"" if roots
             else "No related decision was found.")
    return {
        "summary": (f"The closest match to this incident is event e{symptom['id']}, in \"{session_title}\". {cause} "
                    "This report was matched by keyword rules, without Claude, so treat it as a lead to check rather than a conclusion."),
        "severity": severity,
        "timeline": sorted(timeline, key=lambda t: t["ts"] or "~"),
        "causal_chain": chain,
        "root_cause_decisions": root_items,
        "contributing_factors": [f"{f['title']}" for f in related_findings[:6]] or ["No detector findings in the session."],
        "blast_radius": ("Artifacts shaped by the same decisions: " + ", ".join(artifacts)) if artifacts else
                        "Unknown: no artifacts were linked to the decisions.",
        "remediation": remediation,
        "confidence": "low",
        "open_questions": ["Keyword rules cannot judge cause and effect. Run again with Claude to confirm."],
    }


def _empty_report(incident: dict[str, Any], why: str) -> dict[str, Any]:
    return {
        "summary": why, "severity": "low", "timeline": [], "causal_chain": [], "root_cause_decisions": [],
        "contributing_factors": [], "blast_radius": "Unknown.",
        "remediation": {"immediate": [], "code_fix": [], "process_fixes": [], "detection": []},
        "confidence": "low", "open_questions": ["Ingest the sessions that produced the affected artifact, then re-run."],
    }
