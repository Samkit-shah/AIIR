import json

from aiir.config import Settings
from aiir.notify import Notifier

PROJECT = {"id": 1, "name": "Shop"}


def finding(severity):
    return {"session_id": 1, "event_id": 2, "detector": "d", "severity": severity, "title": f"{severity} thing"}


def notifier(sent, **kw):
    return Notifier(Settings(**{"webhook_url": "https://hooks.example/x", **kw}), send=lambda url, body: sent.append(json.loads(body)))


def test_threshold_and_order():
    sent = []
    n = notifier(sent)
    n.new_findings(PROJECT, [finding("medium"), finding("low")])
    assert sent == []
    n.new_findings(PROJECT, [finding("high"), finding("low"), finding("critical")])
    assert [f["severity"] for f in sent[0]["findings"]] == ["critical", "high"]


def test_slack_gets_text_only():
    sent = []
    notifier(sent, webhook_url="https://hooks.slack.com/services/x").new_findings(PROJECT, [finding("critical")])
    assert list(sent[0]) == ["text"]


def test_delivery_problems_stay_contained():
    def boom(url, body):
        raise OSError("down")

    Notifier(Settings(webhook_url="https://hooks.example/x"), send=boom).new_findings(PROJECT, [finding("critical")])


def test_failed_investigation_says_why():
    sent = []
    notifier(sent).investigation_finished({"id": 3, "project_id": 1, "title": "T", "status": "failed", "error": "No access", "report": None})
    assert "No access" in sent[0]["text"] and sent[0]["status"] == "failed"
