"""The Claude investigator loop, run against a scripted fake client."""

from types import SimpleNamespace

from aiir.agent import run_incident
from aiir.demo import load_demo

REPORT = {
    "summary": "s", "severity": "high", "timeline": [], "causal_chain": [], "root_cause_decisions": [],
    "contributing_factors": [], "blast_radius": "b",
    "remediation": {"immediate": [], "code_fix": [], "process_fixes": [], "detection": []},
    "confidence": "medium", "open_questions": [],
}


def block(**kw):
    return SimpleNamespace(**kw)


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
    def __init__(self, scripted):
        self.scripted = list(scripted)
        self.calls = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(stream=self._stream))
        self.messages = SimpleNamespace(create=self._create)

    def _stream(self, **kwargs):
        self.calls.append({**kwargs, "messages": list(kwargs["messages"])})
        return FakeStream(self.scripted.pop(0))

    def _create(self, **kwargs):  # decision extraction
        return SimpleNamespace(stop_reason="end_turn", content=[block(type="text", text='{"decisions": []}')])


def test_investigator_runs_tools_then_submits(store):
    p = load_demo(store)
    iid = store.list_incidents(p["id"])[-1]["id"]
    client = FakeClient([
        SimpleNamespace(stop_reason="tool_use", content=[
            block(type="tool_use", id="t1", name="trace_artifact", input={"artifact": "/api/admin/export"}),
            block(type="tool_use", id="t2", name="list_findings", input={}),
        ]),
        SimpleNamespace(stop_reason="tool_use", content=[block(type="tool_use", id="t3", name="submit_report", input=REPORT)]),
    ])
    report = run_incident(store, iid, client, "claude-opus-5-5")
    assert report == REPORT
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
