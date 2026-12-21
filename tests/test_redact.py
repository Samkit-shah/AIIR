import json

import pytest

from aiir import demo
from aiir.analysis.detectors import run_detectors
from aiir.ingest import Ingestor
from aiir.redact import Redactor, find_secret

R = Redactor(b"k" * 32)
GH = "ghp_" + "a1B2" * 10


@pytest.mark.parametrize("text, label, leaked", [
    (f"token {GH}", "GitHub token", GH),
    ("sk-ant-" + "x9" * 20, "Anthropic API key", "x9x9x9x9"),
    ("postgres://app:hunter2hunter2@db:5432/x", "Database password", "hunter2hunter2"),
    ('password = "correct-horse"', "Password assignment", "correct-horse"),
    (r'{\"api_key\": \"abcd1234efgh\"}', "Password assignment", "abcd1234efgh"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "Private key block", "MIIabc"),
    ("-----BEGIN PRIVATE KEY-----\nMIIcut off here", "Private key block", "MIIcut"),
])
def test_secrets_are_replaced_with_a_marker(text, label, leaked):
    out = R.text(text)
    assert leaked not in out and f"[REDACTED:{label}:" in out
    assert find_secret(out).label == label
    assert R.text(out) == out  # running twice changes nothing


@pytest.mark.parametrize("text", [
    'password = os.environ["DB_PASSWORD"]', 'password: "${DB_PASSWORD}"', "the secret is in the vault", "task-force-planning-notes-for-this-week",
])
def test_ordinary_text_is_left_alone(text):
    assert R.text(text) == text and find_secret(text) is None


def test_surrounding_text_survives():
    assert R.text("redis://:s3cretpass@cache/0").startswith("redis://:[REDACTED:")
    assert R.text("redis://:s3cretpass@cache/0").endswith("]@cache/0")


def test_same_secret_same_fingerprint_different_key_different_fingerprint():
    a, b = R.text(f"read {GH}"), R.text(f"sent {GH}")
    assert a.split("read ")[1] == b.split("sent ")[1]
    assert Redactor(b"other").text(GH) != R.text(GH)


def test_nested_data_and_secret_named_fields():
    out = R.value({"arguments": {"password": "plainvalue1", "list": [GH], "path": "a.py"}, "n": 3})
    assert "plainvalue1" not in json.dumps(out) and GH not in json.dumps(out)
    assert out["arguments"]["path"] == "a.py" and out["n"] == 3


def test_nothing_stored_contains_the_secret_but_it_is_still_found(store):
    p = store.create_project("t")
    body = json.dumps(demo.research_agent_traces()).encode()
    assert demo.FAKE_GH_TOKEN.encode() in body
    Ingestor(store).otlp_traces(p["id"], body, "application/json")
    dump = "\n".join(store.conn.iterdump())
    assert demo.FAKE_GH_TOKEN not in dump
    [session] = store.list_sessions(p["id"])
    found = [f for f in run_detectors(store.events_for_session(session["id"])) if f.detector == "secret_exposure"]
    assert any(f.severity == "critical" and "GitHub token" in f.title and "fingerprint" in f.detail for f in found)


def test_redaction_can_be_turned_off(store):
    p = store.create_project("t")
    Ingestor(store, redact_secrets=False).otlp_traces(p["id"], json.dumps(demo.research_agent_traces()).encode(), "application/json")
    assert store.search_events(p["id"], query=demo.FAKE_GH_TOKEN)


def test_a_secret_field_is_redacted_in_both_copies_of_the_arguments(store):
    p = store.create_project("t")
    args = {"url": "https://x.example", "headers": {"Authorization": "Bearer opaque-value-123"}, "password": "two words here"}
    long = {"note": "x" * 19_950, "key": GH}  # cutting the text before redaction would leave half a token
    lines = [json.dumps({"type": "assistant", "sessionId": "s", "uuid": str(i), "timestamp": "2026-01-01T00:00:00Z", "message": {
        "role": "assistant", "content": [{"type": "tool_use", "id": str(i), "name": "http", "input": a}]}}) for i, a in enumerate((args, long))]
    Ingestor(store).file(p["id"], "\n".join(lines).encode(), "s.jsonl")
    stored = json.dumps(store.search_events(p["id"]))
    assert "opaque-value-123" not in stored and "two words here" not in stored and GH[:20] not in stored
    assert "https://x.example" in stored


def test_authorization_headers_in_commands_are_redacted():
    assert "abcdefgh12345" not in R.text("curl -H 'Authorization: Bearer abcdefgh12345' https://x")
    assert R.text('-H "Authorization: Bearer $TOKEN"') == '-H "Authorization: Bearer $TOKEN"'
