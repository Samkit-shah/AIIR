import json

import pytest

from aiir import demo
from aiir.cli import main
from aiir.config import ConfigError, load_settings


@pytest.fixture(autouse=True)
def environment(monkeypatch, tmp_path):
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "AIIR_ADMIN_PASSWORD", "AIIR_ALLOW_NO_AUTH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AIIR_DB", str(tmp_path / "cli.db"))


def test_ingest_analyse_investigate(tmp_path, capsys):
    path = tmp_path / "s.jsonl"
    path.write_text(demo.FILES["search_sort_claude_code_session.jsonl"]())
    main(["project", "create", "Shop"])
    main(["ingest", "Shop", str(path)])
    main(["analyze", "Shop"])
    capsys.readouterr()
    main(["investigate", "Shop", "--title", "SQL injection", "--description", "/search?sort= in app/search.py", "--json"])
    report = json.loads(capsys.readouterr().out)
    assert report["root_cause_decisions"][0]["actor"] == "main"
    main(["investigate", "Shop", "--incident", "1"])
    assert capsys.readouterr().out.startswith("# Incident report: SQL injection")


def test_tokens_are_listed_only_on_request(capsys):
    main(["project", "create", "Shop"])
    capsys.readouterr()
    main(["project", "list"])
    assert "aiir_" not in capsys.readouterr().out
    main(["project", "list", "--show-tokens"])
    assert "aiir_" in capsys.readouterr().out


def test_errors_exit_with_a_reason(tmp_path, capsys):
    main(["project", "create", "Shop"])
    main(["project", "create", "Other"])
    junk = tmp_path / "junk.jsonl"
    junk.write_text("hello")
    for argv, reason in (
        (["ingest", "Shop", str(junk)], "Nothing was ingested"),
        (["ingest", "Nope", str(junk)], "No project"),
        (["investigate", "Shop", "--incident", "9"], "no incident 9"),
        (["serve", "--host", "0.0.0.0"], "without a password"),
    ):
        with pytest.raises(SystemExit) as stop:
            main(argv)
        assert reason in str(stop.value), argv


@pytest.mark.parametrize("name, value", [("AIIR_MAX_UPLOAD_MB", "lots"), ("AIIR_MAX_UPLOAD_MB", "0"), ("AIIR_REDACT_SECRETS", "maybe"),
                                         ("AIIR_WEBHOOK_URL", "file:///etc/passwd"), ("AIIR_ALERT_SEVERITY", "urgent")])
def test_bad_settings_are_named(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError, match=name):
        load_settings()
