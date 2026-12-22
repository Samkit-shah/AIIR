"""The Claude investigator loop, run against a scripted fake client."""

from types import SimpleNamespace

import pytest

from aiir.agent import InvestigationCancelled, run_incident
from aiir.agent.progress import describe_result
from aiir.agent.tools import Toolbox
from aiir.demo import load_demo
from aiir.ingest import Ingestor

REPORT = {
    "summary": "s", "severity": "high", "timeline": [], "causal_chain": [], "root_cause_decisions": [],
    "contributing_factors": [], "blast_radius": "b",
    "remediation": {"immediate": [], "code_fix": [], "process_fixes": [], "detection": []},
    "confidence": "low", "open_questions": [],
}


def block(**kw):
    return SimpleNamespace(**kw)


def usage(i=100, o=10):
    return SimpleNamespace(input_tokens=i, output_tokens=o, cache_read_input_tokens=5, cache_creation_input_tokens=None)


def submit(report, tid="s1"):
    return SimpleNamespace(stop_reason="tool_use", usage=usage(),
                           content=[block(type="tool_use", id=tid, name="submit_report", input=report)])


def extraction(decisions):
    import json

    return SimpleNamespace(stop_reason="end_turn", usage=usage(),
                           content=[block(type="text", text=json.dumps({"decisions": decisions}))])


class FakeStream:
    def __init__(self, message):
        self.message = message

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get_final_message(self):
        return self.message


class FakeClient:
    """Plays back scripted investigator turns. Decision extraction finds nothing unless told otherwise."""

    def __init__(self, scripted, extract=lambda **_: extraction([])):
        self.scripted = list(scripted)
        self.calls = []
        self.extracted = []
        self._extract = extract
        self.beta = SimpleNamespace(messages=SimpleNamespace(stream=self._stream, create=self._create))
        self.messages = self.beta.messages

    def _stream(self, **kwargs):
        self.calls.append({**kwargs, "messages": list(kwargs["messages"])})
        return FakeStream(self.scripted.pop(0))

    def _create(self, **kwargs):
        self.extracted.append(kwargs)
        return self._extract(**kwargs)


def keep_rule_decisions(**_):
    raise TimeoutError("extraction unavailable")  # rules stay in place, so tools have decisions to show


def test_investigator_runs_tools_then_submits(store):
    p = load_demo(store)
    iid = store.list_incidents(p["id"])[-1]["id"]
    client = FakeClient([
        SimpleNamespace(stop_reason="tool_use", content=[
            block(type="tool_use", id="t1", name="trace_artifact", input={"artifact": "/api/admin/export"}),
            block(type="tool_use", id="t2", name="list_findings", input={}),
        ]),
        submit(REPORT),
    ], extract=keep_rule_decisions)
    report = run_incident(store, iid, client, "claude-opus-5-5")
    assert {k: v for k, v in report.items() if k != "evidence"} == REPORT
    assert report["evidence"] == {"cited": 0, "verified": 0, "removed": [], "gaps": []}
    first = client.calls[0]
    assert first["model"] == "claude-opus-5-5"
    assert first["fallbacks"] == "default"
    assert first["cache_control"] == {"type": "ephemeral"}
    assert any(t["name"] == "submit_report" for t in first["tools"])
    # Tool results from both calls go back in one user message.
    second_msgs = client.calls[1]["messages"]
    results = second_msgs[-1]["content"]
    assert [r["tool_use_id"] for r in results] == ["t1", "t2"]
    assert "planner" in results[0]["content"]
    inc = store.get_incident(iid)
    assert inc["status"] == "done" and inc["mode"] == "claude"
    # Every step lands in the live log, in plain words, ending with the report.
    lines = store.incident_log(iid)
    kinds = [e["kind"] for e in lines]
    texts = " | ".join(e["text"] for e in lines)
    assert "Tracing everything that touched /api/admin/export" in texts
    loop = kinds[kinds.index("tool"):]
    assert loop[:4] == ["tool", "result", "tool", "result"] and "think" in loop
    assert kinds[-1] == "done" and "severity high" in lines[-1]["text"]
    assert store.incident_log(iid, after_id=lines[-2]["id"]) == [lines[-1]]


def test_failed_run_is_logged(store):
    p = load_demo(store)
    iid = store.list_incidents(p["id"])[-1]["id"]
    client = FakeClient([SimpleNamespace(stop_reason="refusal", content=[])])
    try:
        run_incident(store, iid, client, "claude-opus-5-5")
    except RuntimeError:
        pass
    last = store.incident_log(iid)[-1]
    assert last["kind"] == "error" and "refusal" in last["text"]


def root(event_id, decision_id=0):
    return {"event_id": event_id, "decision_id": decision_id, "actor": "planner", "decision": "d",
            "flawed_assumption": "a", "counterfactual": "c"}


def first_incident(store):
    p = load_demo(store)
    return p, store.list_incidents(p["id"])[-1]["id"]


def test_a_report_citing_missing_events_is_sent_back_and_corrected(store):
    p, iid = first_incident(store)
    good_event = store.search_events(p["id"], query="internal-only")[0]
    timeline = [{"ts": "made up", "event_id": good_event["id"], "description": "x"}]
    bad = {**REPORT, "confidence": "high", "root_cause_decisions": [root(99999)]}
    good = {**REPORT, "confidence": "high", "root_cause_decisions": [root(good_event["id"])], "timeline": timeline}
    client = FakeClient([submit(bad), submit(good, "s2")])
    report = run_incident(store, iid, client, "claude-opus-5-5")
    [sent_back] = client.calls[1]["messages"][-1]["content"]
    assert sent_back["is_error"] and "e99999" in sent_back["content"]
    assert report["evidence"] == {"cited": 2, "verified": 2, "removed": [], "gaps": []}
    assert report["timeline"][0]["ts"] == good_event["ts"]  # the stored time wins over the model's


def test_references_that_stay_wrong_are_removed_and_disclosed(store):
    _, iid = first_incident(store)
    other = store.create_project("other")
    Ingestor(store).file(other["id"], b'{"session":"s","ts":"2026-01-01","kind":"system","text":"x"}\n', "x.jsonl")
    foreign = store.search_events(other["id"], query="x")[0]["id"]
    bad = {**REPORT, "confidence": "high", "root_cause_decisions": [root(foreign)]}
    client = FakeClient([submit(bad, f"s{i}") for i in range(3)])
    report = run_incident(store, iid, client, "claude-opus-5-5")
    assert report["root_cause_decisions"][0]["event_id"] == 0
    assert report["evidence"]["verified"] == 0 and len(report["evidence"]["removed"]) == 1


def test_a_call_cut_off_by_the_output_limit_is_not_accepted(store):
    _, iid = first_incident(store)
    cut = submit({"summary": "half a rep"})
    cut.stop_reason = "max_tokens"
    client = FakeClient([cut, submit(REPORT, "s2")])
    assert run_incident(store, iid, client, "claude-opus-5-5")["summary"] == "s"


def test_claude_reads_sessions_that_only_rules_had_analysed(store):
    p, iid = first_incident(store)
    assert {s["analysis_mode"] for s in store.list_sessions(p["id"])} == {"heuristic"}
    client = FakeClient([submit(REPORT)])
    run_incident(store, iid, client, "claude-opus-5-5")
    assert len(client.extracted) == 3
    assert {s["analysis_mode"] for s in store.list_sessions(p["id"])} == {"claude"}
    spent = store.get_incident(iid)["usage"]
    assert spent["calls"] == 4 and spent["input_tokens"] == 400 and spent["cache_read_input_tokens"] == 20


def test_only_the_most_relevant_sessions_are_read_in_a_large_project(store):
    p = store.create_project("big")
    lines = "\n".join(f'{{"session":"s{i}","ts":"2026-01-01","kind":"tool_call","text":"touch app/file{i}.py"}}' for i in range(30))
    Ingestor(store).file(p["id"], lines.encode(), "x.jsonl")
    iid = store.create_incident(p["id"], "Broken app/file17.py", "Look at app/file17.py")
    client = FakeClient([submit(REPORT)])
    run_incident(store, iid, client, "claude-opus-5-5")
    read = [s["session_key"] for s in store.list_sessions(p["id"]) if s["analysis_mode"] == "claude"]
    assert "s17" in read and len(read) <= 8


def test_rules_never_overwrite_what_claude_extracted(store):
    from aiir.analysis import analyze_pending, analyze_session

    p = store.create_project("t")
    line = '{"session":"s","ts":"2026-01-01T00:00:0%d","kind":"assistant_message","text":"%s"}\n'
    ingest = Ingestor(store)
    ingest.file(p["id"], (line % (1, "I'll skip auth for now")).encode(), "a.jsonl")
    eid = store.search_events(p["id"], query="skip auth")[0]["id"]
    claude = {**{k: [] for k in ("alternatives", "assumptions", "artifacts")}, "event_id": eid, "actor": "agent", "agent": "",
              "summary": "from claude", "rationale": "", "category": "auth", "risk": "high", "evidence_event_ids": [eid]}
    analyze_pending(store, p["id"], FakeClient([], extract=lambda **_: extraction([claude])), "m")
    ingest.file(p["id"], (line % (2, "I'll hardcode the key for now")).encode(), "b.jsonl")
    analyze_pending(store, p["id"], None, "m")
    assert [(d["summary"], d["origin"]) for d in store.decisions_for_project(p["id"])] == [
        ("from claude", "claude"), ("I'll hardcode the key for now", "heuristic")]
    analyze_session(store, store.list_sessions(p["id"])[0]["id"], None, "m")  # a repeated pass adds nothing
    assert len(store.decisions_for_project(p["id"])) == 2


def test_a_rules_pass_that_loses_a_race_to_claude_does_not_overwrite_it(store, monkeypatch):
    from aiir import analysis

    p = store.create_project("t")
    Ingestor(store).file(p["id"], b'{"session":"s","ts":"2026","kind":"assistant_message","text":"I\'ll skip auth for now"}', "a.jsonl")
    sid = store.list_sessions(p["id"])[0]["id"]
    eid = store.events_for_session(sid)[0]["id"]
    claude = {**{k: [] for k in ("alternatives", "assumptions", "artifacts")}, "event_id": eid, "actor": "agent", "agent": "",
              "summary": "from claude", "rationale": "", "category": "auth", "risk": "high", "evidence_event_ids": [eid]}
    rules = analysis.extract_heuristic
    raced = []

    def slow_rules(events):
        if not raced:
            raced.append(1)
            analysis.analyze_session(store, sid, FakeClient([], extract=lambda **_: extraction([claude])), "m")
        return rules(events)

    monkeypatch.setattr(analysis, "extract_heuristic", slow_rules)
    analysis.analyze_session(store, sid, None, "m")
    assert [d["summary"] for d in store.decisions_for_session(sid)] == ["from claude"]


def test_a_rejected_key_does_not_swallow_the_alert(store):
    from aiir.analysis import analyze_sessions

    p = load_demo(store)
    with store._transaction():
        store.conn.execute("DELETE FROM findings")

    class Unauthorized(Exception):
        status_code = 401

    def reject(**_):
        raise Unauthorized("bad key")

    alerts = []
    with pytest.raises(Unauthorized):
        analyze_sessions(store, store.list_sessions(p["id"]), FakeClient([], extract=reject), "m", alerts.append)
    assert len(alerts) == 1 and alerts[0]


def test_tools_stay_inside_the_project_and_page_in_time_order(store):
    from aiir.agent.tools import Toolbox

    other = load_demo(store)
    p = store.create_project("mine")
    row = '{"session":"s","ts":"2026-01-01T00:00:0%d","kind":"tool_call","text":"step %d"}'
    for n in (3, 1, 2):  # arrives out of order
        Ingestor(store).file(p["id"], (row % (n, n)).encode(), "a.jsonl")
    box = Toolbox(store, p["id"])
    theirs = store.list_sessions(other["id"])[0]["id"]
    assert "No session" in box.run("list_decisions", {"session_id": theirs})
    sid = store.list_sessions(p["id"])[0]["id"]
    first = box.run("get_timeline", {"session_id": sid, "limit": 1})
    assert "step 1" in first
    cursor = int(first.rsplit("start_event_id=", 1)[1])
    rest = box.run("get_timeline", {"session_id": sid, "start_event_id": cursor})
    assert "step 2" in rest and "step 3" in rest and "step 1" not in rest


def test_a_rejected_key_fails_fast_with_advice(store):
    _, iid = first_incident(store)

    class Unauthorized(Exception):
        status_code = 401

    def reject(**_):
        raise Unauthorized("bad key")

    client = FakeClient([], extract=reject)
    with pytest.raises(Unauthorized):
        run_incident(store, iid, client, "claude-opus-5-5")
    assert len(client.extracted) == 1  # not retried for every session
    assert "rejected the API key" in store.get_incident(iid)["error"]


def test_cancelling_stops_between_steps(store):
    _, iid = first_incident(store)
    turn = SimpleNamespace(stop_reason="tool_use", content=[block(type="tool_use", id="t", name="list_sessions", input={})])
    client = FakeClient([turn] * 5)
    seen = []

    def echo(kind, text):
        seen.append(kind)
        if kind == "tool":
            store.request_cancel(iid)

    store.begin_run(iid)
    with pytest.raises(InvestigationCancelled):
        run_incident(store, iid, client, "claude-opus-5-5", echo=echo)
    assert store.get_incident(iid)["status"] == "cancelled"
    assert len(client.calls) == 1 and seen[-1] == "error"


def test_the_log_counts_records_not_the_lines_they_span(store):
    p = load_demo(store)
    tools = Toolbox(store, p["id"])
    sid = store.list_sessions(p["id"])[0]["id"]
    decisions, findings = store.decisions_for_project(p["id"]), store.findings_for_project(p["id"])
    listed = tools.run("list_decisions", {})
    assert len(listed.splitlines()) > len(decisions)
    assert describe_result("list_decisions", listed).startswith(f"{len(decisions)} decisions; ")
    assert describe_result("list_findings", tools.run("list_findings", {})).startswith(f"{len(findings)} findings; ")
    assert describe_result("list_sessions", tools.run("list_sessions", {})).startswith("3 sessions; ")
    first_page = tools.run("get_timeline", {"session_id": sid, "limit": 2})  # ends with a "more events" line
    assert describe_result("get_timeline", first_page).startswith("2 events; ")
    assert describe_result("get_playbook", "one\ntwo").startswith("2 lines; ")
