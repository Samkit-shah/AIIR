import json
import sqlite3

import pytest

from aiir.db import Store
from aiir.demo import load_demo
from aiir.models import Event, ParsedBatch
from aiir.schema import BASELINE, MIGRATIONS


def event(ref, text="", ts="2026-01-01T00:00:00Z", session="s"):
    return Event(session_key=session, ts=ts, kind="assistant_message", source="t", text=text, ref=ref)


def save(store, pid, *events):
    batch = ParsedBatch()
    for e in events:
        batch.add(e)
    return store.save_batch(pid, batch)


def test_a_version_0_1_database_is_upgraded_in_place(tmp_path):
    path = str(tmp_path / "old.db")
    conn = sqlite3.connect(path)
    conn.executescript(BASELINE)
    report = {"remediation": {"immediate": ["Rotate it"], "code_fix": [], "process_fixes": ["Add a rule"], "detection": []}}
    conn.executescript("""
        INSERT INTO projects VALUES (1, 'Old', 'aiir_tok', '2026-01-01');
        INSERT INTO sessions (id, project_id, session_key, source, analyzed_at) VALUES (1, 1, 'a', 't', 'x'), (2, 1, 'b', 't', 'x'), (3, 1, 'c', 't', NULL);
        INSERT INTO events (id, project_id, session_id, ts, kind, source, actor) VALUES (7, 1, 1, 't', 'system', 't', 'system');
        INSERT INTO decisions (project_id, session_id, actor, summary, origin) VALUES (1, 1, 'agent', 'd', 'claude');
        INSERT INTO findings (project_id, session_id, event_id, detector, severity, title, created_at) VALUES (1, 1, 7, 'x', 'high', 't', 'n');
    """)
    conn.execute("INSERT INTO incidents (id, project_id, title, description, status, report, created_at) VALUES (1, 1, 't', 'd', 'done', ?, 'n')",
                 (json.dumps(report),))
    conn.commit()
    conn.close()

    store = Store(path)
    assert store.project_by_token("aiir_tok")["name"] == "Old"
    assert [(s["analysis_mode"], s["analyzed_event_id"]) for s in sorted(store.list_sessions(1), key=lambda s: s["id"])] == [
        ("claude", 7), ("heuristic", 0), (None, 0)]
    assert store.finding_counts(1)["open"] == 1
    assert {a["text"] for a in store.list_actions(1)} == {"Rotate it", "Add a rule"}
    key = store.secret_key
    store.close()
    assert Store(path).secret_key == key  # reopening does not migrate again


def test_a_database_from_a_newer_version_is_refused(tmp_path):
    path = str(tmp_path / "new.db")
    Store(path).close()
    conn = sqlite3.connect(path)
    conn.execute(f"PRAGMA user_version = {len(MIGRATIONS) + 1}")
    conn.commit()
    conn.close()
    with pytest.raises(RuntimeError, match="newer AIIR"):
        Store(path)


def test_a_failed_batch_leaves_nothing_behind(store):
    p = store.create_project("t")
    with pytest.raises(sqlite3.Error):
        save(store, p["id"], event("1"), event(object()))  # SQLite cannot bind the second one
    assert store.list_sessions(p["id"]) == []


def test_search_treats_wildcards_literally(store):
    p = store.create_project("t")
    save(store, p["id"], event("1", "app/user_name.py"), event("2", "app/userXname.py"), event("3", "100% done"))
    assert [e["ref"] for e in store.search_events(p["id"], query="user_name")] == ["1"]
    assert [e["ref"] for e in store.search_events(p["id"], query="100%")] == ["3"]


def test_events_arriving_during_analysis_keep_the_session_pending(store):
    p = store.create_project("t")
    save(store, p["id"], event("1"))
    [s] = store.list_sessions(p["id"])
    save(store, p["id"], event("2"))
    store.save_analysis(s, [], mode="heuristic", after_event_id=0, through_event_id=1, event_count=1, only_if_unchanged=True)  # the pass only saw the first event
    assert store.sessions_needing_analysis(p["id"])
    [s] = store.list_sessions(p["id"])
    assert store.save_analysis(s, [], mode="heuristic", after_event_id=0, through_event_id=2, event_count=2, only_if_unchanged=True)
    assert not store.sessions_needing_analysis(p["id"])


def test_event_position_matches_timeline_order(store):
    p = store.create_project("t")
    save(store, p["id"], event("late", ts="2026-01-01T00:00:09Z"), event("a"), event("b"))
    [s] = store.list_sessions(p["id"])
    timeline = store.events_for_session(s["id"])
    assert [store.event_position(e) for e in timeline] == [0, 1, 2]
    assert store.events_for_session(s["id"], limit=1, offset=2) == [timeline[2]]


def test_only_one_run_at_a_time_and_restart_recovery(store):
    p = store.create_project("t")
    iid = store.create_incident(p["id"], "t", "d")
    assert store.begin_run(iid) and not store.begin_run(iid)
    assert store.fail_interrupted_runs("restarted") == 1
    assert store.get_incident(iid)["status"] == "failed"
    assert store.begin_run(iid)


def test_rerunning_keeps_completed_actions(store):
    p = store.create_project("t")
    iid = store.create_incident(p["id"], "t", "d")
    store.replace_open_actions(iid, {"immediate": ["Rotate", "Old step"]})
    rotate = store.list_actions(iid)[0]
    assert store.set_action_done(iid, rotate["id"], True)
    assert not store.set_action_done(iid + 1, rotate["id"], True)
    store.replace_open_actions(iid, {"immediate": ["Rotate", "New step"]})
    assert [(a["text"], bool(a["done_at"])) for a in store.list_actions(iid)] == [("Rotate", True), ("New step", False)]
    assert "Completed: Rotate" in [n["text"] for n in store.list_notes(iid)]


def test_triage_status_survives_reanalysis(store):
    from aiir.analysis import analyze_pending

    p = load_demo(store)
    f = store.findings_for_project(p["id"])[0]
    store.set_finding_status(f["id"], "false_positive")
    store.reset_analysis(p["id"])
    alerts = []
    analyze_pending(store, p["id"], None, "m", on_new_findings=alerts.append)
    assert store.get_finding(f["id"])["status"] == "false_positive"
    assert alerts == []  # nothing new, so nobody is alerted twice
