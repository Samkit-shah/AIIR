import json
import re
import time
from dataclasses import replace

import pytest
from fastapi import Request, Response
from fastapi.testclient import TestClient

from aiir import demo
from aiir.config import ConfigError, Settings
from aiir.demo import load_demo
from aiir.ingest import Ingestor
from aiir.notify import Notifier
from aiir.web.app import create_app
from aiir.web.security import Authenticator, safe_next


def make(store, settings):
    return TestClient(create_app(settings, store))


def test_otlp_endpoint_requires_matching_token(store, settings):
    c = make(store, settings)
    a = store.create_project("a")
    b = store.create_project("b")
    body = json.dumps(demo.research_agent_traces())
    assert c.post(f"/otlp/{a['id']}/v1/traces", content=body).status_code == 401
    r = c.post(f"/otlp/{a['id']}/v1/traces", content=body,
               headers={"Authorization": f"Bearer {b['ingest_token']}", "content-type": "application/json"})
    assert r.status_code == 403
    r = c.post(f"/otlp/{a['id']}/v1/traces", content=body,
               headers={"Authorization": f"Bearer {a['ingest_token']}", "content-type": "application/json"})
    assert r.status_code == 200
    assert len(store.list_sessions(a["id"])) == 1 and not store.list_sessions(b["id"])
    assert c.post("/v1/traces", content=b"garbage", headers={"x-aiir-token": a["ingest_token"],
                                                              "content-type": "application/x-protobuf"}).status_code == 400


def test_upload_and_pages(store, settings):
    c = make(store, settings)
    p = store.create_project("web")
    files = [("files", ("s.jsonl", demo.FILES["search_sort_claude_code_session.jsonl"](), "application/json")),
             ("files", ("bad.txt", "hello", "text/plain"))]
    r = c.post(f"/p/{p['id']}/upload", files=files)
    assert r.status_code == 200 and "Claude Code transcript" in r.text and "Could not recognise" in r.text
    sid = store.list_sessions(p["id"])[0]["id"]
    assert "f-string" in c.get(f"/p/{p['id']}/sessions/{sid}").text
    assert c.get(f"/p/{p['id']}").status_code == 200
    assert c.get("/p/999").status_code == 404


def test_incident_flow_offline(store, settings):
    c = make(store, settings)
    r = c.post("/demo", follow_redirects=False)
    pid = int(r.headers["location"].rsplit("/", 1)[-1])
    r = c.post(f"/p/{pid}/incidents", data={"title": "SQL injection via sort", "description": "/search?sort= in app/search.py"},
               follow_redirects=False)
    iid = int(r.headers["location"].rsplit("/", 1)[-1])
    for _ in range(50):
        if store.get_incident(iid)["status"] in ("done", "failed"):
            break
        time.sleep(0.1)
    assert store.get_incident(iid)["status"] == "done"
    page = c.get(f"/p/{pid}/incidents/{iid}").text
    assert "Root-cause decisions" in page and "Investigation log" in page
    log = c.get(f"/p/{pid}/incidents/{iid}/log").json()
    assert log["status"] == "done"
    assert log["entries"][0]["text"].startswith("Queued") and log["entries"][-1]["kind"] == "done"
    assert any("Closest match" in e["text"] for e in log["entries"])
    assert c.get(f"/p/{pid}/incidents/{iid}/log?after={log['entries'][-1]['id']}").json()["entries"] == []
    assert c.get(f"/p/{pid}/incidents/99999/log").status_code == 404
    md = c.get(f"/p/{pid}/incidents/{iid}/report.md")
    assert md.status_code == 200 and md.text.startswith("# Incident report")


def finish(store, iid):
    for _ in range(100):
        if store.get_incident(iid)["status"] not in ("queued", "running"):
            return store.get_incident(iid)
        time.sleep(0.05)
    raise AssertionError("investigation did not finish")


# ---- sign-in and request protection ------------------------------------------------

@pytest.fixture
def locked(store, settings):
    return make(store, replace(settings, admin_password="s3cret", allow_no_auth=False))


def test_sign_in_with_the_form(locked):
    r = locked.get("/p/1/findings?status=all", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login?next=/p/1/findings%3Fstatus%3Dall"
    assert locked.post("/login", data={"password": "nope"}).status_code == 401
    r = locked.post("/login", data={"password": "s3cret", "next": "/?a=1"}, follow_redirects=False)
    assert r.headers["location"] == "/?a=1"
    assert "HttpOnly" in r.headers["set-cookie"] and "SameSite=lax" in r.headers["set-cookie"]
    assert locked.get("/", follow_redirects=False).status_code == 200
    locked.post("/logout")
    assert locked.get("/", follow_redirects=False).status_code == 303


def test_basic_auth_for_scripts_and_open_endpoints(locked):
    assert locked.get("/api/v1/projects").status_code == 401
    assert locked.get("/api/v1/projects", auth=("any", "s3cret")).status_code == 200
    assert locked.get("/healthz").status_code == 200 and locked.get("/static/style.css").status_code == 200


def test_forged_and_expired_cookies_are_rejected(locked):
    for value in ("9999999999.deadbeef", "9999999999.", "", "x.y", "é.é"):
        assert locked.get("/", headers={"cookie": f"aiir_session={value}".encode()}, follow_redirects=False).status_code == 303
    auth = Authenticator(Settings(admin_password="s3cret", session_hours=-1), b"k")
    r = Response()
    auth.sign_in(r)
    cookie = r.headers["set-cookie"].split(";")[0]
    request = Request({"type": "http", "headers": [(b"cookie", cookie.encode())]})
    assert not auth.is_signed_in(request)


def test_password_guessing_is_throttled(locked):
    for _ in range(10):
        assert locked.post("/login", data={"password": "nope"}).status_code == 401
    assert locked.post("/login", data={"password": "s3cret"}).status_code == 429
    assert locked.get("/api/v1/projects", auth=("a", "s3cret")).status_code == 429


@pytest.mark.parametrize("target", ["//evil.example", "https://evil.example", "/\\evil.example", "/\nx", ""])
def test_sign_in_never_redirects_off_site(target):
    assert safe_next(target) == "/"


def test_cross_site_posts_are_blocked(store, settings):
    c = make(store, settings)
    for headers in ({"Origin": "https://evil.example"}, {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
                    {"Origin": "null"}):
        assert c.post("/projects", data={"name": "x"}, headers=headers).status_code == 403, headers
    assert store.list_projects() == []
    assert c.post("/projects", data={"name": "x"}, headers={"Origin": "http://testserver"}).status_code == 200


def test_without_a_password_only_localhost_is_served(store, settings):
    c = make(store, replace(settings, allow_no_auth=False))
    assert c.get("/").status_code == 403  # Host: testserver
    assert c.get("/", headers={"Host": "localhost:8000"}).status_code == 200
    with pytest.raises(ConfigError):
        Settings().check_exposure("0.0.0.0")
    Settings(admin_password="x").check_exposure("0.0.0.0")
    Settings().check_exposure("127.0.0.1")


def test_oversized_bodies_are_refused_with_and_without_a_declared_length(store, settings):
    c = make(store, replace(settings, max_upload_mb=1))
    p = store.create_project("p")
    headers = {"Authorization": f"Bearer {p['ingest_token']}"}
    big = b"x" * (1024 * 1024 + 1)
    assert c.post("/v1/traces", content=big, headers=headers).status_code == 413
    assert c.post("/v1/traces", content=(big[i:i + 65536] for i in range(0, len(big), 65536)), headers=headers).status_code == 413


def test_security_headers_and_no_inline_scripts(store, settings):
    c = make(store, settings)
    pid = load_demo(store)["id"]
    for path in ("/", f"/p/{pid}", f"/p/{pid}/connect", f"/p/{pid}/findings", f"/p/{pid}/sessions/1", f"/p/{pid}/incidents/1"):
        r = c.get(path)
        assert "script-src 'self';" in r.headers["content-security-policy"] and r.headers["x-frame-options"] == "DENY"
        assert not re.search(r"<script(?![^>]*\bsrc=)|\son\w+=", r.text), path


# ---- live telemetry -------------------------------------------------------------------

def test_live_telemetry_is_analysed_and_alerts(store, settings):
    sent = []
    p = store.create_project("live")
    notifier = Notifier(replace(settings, webhook_url="https://hooks.example/x"), send=lambda url, body: sent.append(json.loads(body)))
    with TestClient(create_app(settings, store, notifier)) as c:
        r = c.post(f"/otlp/{p['id']}/v1/traces", content=json.dumps(demo.research_agent_traces()),
                   headers={"Authorization": f"Bearer {p['ingest_token']}", "content-type": "application/json"})
        assert r.status_code == 200
        for _ in range(100):
            if sent:
                break
            time.sleep(0.05)
    assert store.finding_counts(p["id"])["open"] == 2 and not store.sessions_needing_analysis(p["id"])
    [alert] = sent
    assert alert["event"] == "findings.new" and "2 new findings in live" in alert["text"]
    assert demo.FAKE_GH_TOKEN not in json.dumps(alert)


def test_restart_closes_abandoned_runs(store, settings):
    p = store.create_project("p")
    iid = store.create_incident(p["id"], "t", "d")
    store.begin_run(iid)
    with TestClient(create_app(settings, store)) as c:
        assert "restarted while this investigation was running" in c.get(f"/p/{p['id']}/incidents/{iid}").text


# ---- response workflow --------------------------------------------------------------------

def test_responding_to_an_incident(store, settings):
    c = make(store, settings)
    pid = load_demo(store)["id"]
    iid = store.list_incidents(pid)[0]["id"]
    base = f"/p/{pid}/incidents/{iid}"
    c.post(f"{base}/run")
    assert finish(store, iid)["status"] == "done"
    action = store.list_actions(iid)[0]
    c.post(f"{base}/actions/{action['id']}", data={"done": "true"})
    c.post(f"{base}/status", data={"status": "contained"})
    c.post(f"{base}/notes", data={"text": "Told <b>legal</b>"})
    page = c.get(base).text
    assert 'aria-checked="true"' in page and "Told &lt;b&gt;legal&lt;/b&gt;" in page and "Response status set to contained" in page
    md = c.get(f"{base}/report.md").text
    assert f"- [x] {action['text']}" in md and "Told <b>legal</b>" in md and "**Response:** contained" in md
    assert c.post(f"{base}/status", data={"status": "bogus"}).status_code == 422


def test_triage_and_investigate_from_a_finding(store, settings):
    c = make(store, settings)
    pid = load_demo(store)["id"]
    f = store.findings_for_project(pid)[0]
    r = c.post(f"/p/{pid}/findings/{f['id']}", data={"status": "resolved", "back": "https://evil.example"}, follow_redirects=False)
    assert r.headers["location"] == f"/p/{pid}/findings"
    assert f'id="f{f["id"]}"' not in c.get(f"/p/{pid}/findings").text
    assert f'id="f{f["id"]}"' in c.get(f"/p/{pid}/findings?status=resolved").text
    assert f"flagged event e{f['event_id']}" in c.get(f"/p/{pid}/incidents/new?finding={f['id']}").text


def test_rows_from_another_project_are_not_reachable(store, settings):
    c = make(store, settings)
    pid = load_demo(store)["id"]
    other = store.create_project("other")["id"]
    fid, iid = store.findings_for_project(pid)[0]["id"], store.list_incidents(pid)[0]["id"]
    assert c.get(f"/p/{other}/sessions/1").status_code == 404
    assert c.get(f"/p/{other}/incidents/{iid}").status_code == 404
    assert c.post(f"/p/{other}/findings/{fid}", data={"status": "resolved"}).status_code == 404
    assert c.post(f"/p/{other}/incidents/{iid}/notes", data={"text": "x"}).status_code == 404
    assert c.patch(f"/api/v1/projects/{other}/findings/{fid}", json={"status": "resolved"}).status_code == 404


def test_long_sessions_are_paged_and_event_links_land_on_the_right_page(store, settings):
    c = make(store, settings)
    p = store.create_project("long")
    lines = "\n".join(json.dumps({"session": "s", "ts": f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}Z", "kind": "system", "text": f"step {i}"})
                      for i in range(700))
    Ingestor(store).file(p["id"], lines.encode(), "x.jsonl")
    [s] = store.list_sessions(p["id"])
    target = store.search_events(p["id"], query="step 650")[0]["id"]
    url = f"/p/{p['id']}/sessions/{s['id']}"
    assert f'id="e{target}"' not in c.get(url).text
    linked = c.get(f"{url}?event={target}").text
    assert f'id="e{target}"' in linked and "601–700 of 700" in linked


def test_token_is_masked_and_can_be_replaced(store, settings):
    c = make(store, settings)
    p = store.create_project("p")
    visible = re.sub(r"<[^>]*>", "", c.get(f"/p/{p['id']}/connect").text)
    assert p["ingest_token"] not in visible
    c.post(f"/p/{p['id']}/token")
    assert store.project_by_token(p["ingest_token"]) is None


def test_deleting_a_project_needs_its_name(store, settings):
    c = make(store, settings)
    p = store.create_project("Keep me")
    assert c.post(f"/p/{p['id']}/delete", data={"confirm": "keep"}).status_code == 400
    assert store.get_project(p["id"])
    c.post(f"/p/{p['id']}/delete", data={"confirm": "Keep me"})
    assert store.get_project(p["id"]) is None


# ---- JSON API ----------------------------------------------------------------------------

def test_api_round_trip(store, settings):
    c = make(store, settings)
    created = c.post("/api/v1/projects", json={"name": "API"})
    assert created.status_code == 201 and created.json()["ingest_token"].startswith("aiir_")
    assert "ingest_token" not in c.get("/api/v1/projects").json()["items"][0]
    pid = load_demo(store)["id"]
    base = f"/api/v1/projects/{pid}"
    page = c.get(f"{base}/findings", params={"severity": "critical", "limit": 1}).json()
    assert page["total"] == 2 and len(page["items"]) == 1
    assert c.patch(f"{base}/findings/{page['items'][0]['id']}", json={"status": "acknowledged"}).json()["status"] == "acknowledged"
    r = c.post(f"{base}/incidents", json={"title": "SQL injection via sort", "description": "/search?sort="})
    assert r.status_code == 201
    iid = r.json()["id"]
    finish(store, iid)
    got = c.get(f"{base}/incidents/{iid}").json()
    assert got["report"]["root_cause_decisions"] and got["actions"]
    assert c.patch(f"{base}/incidents/{iid}", json={"response_status": "resolved"}).json()["response_status"] == "resolved"
    assert c.get(f"{base}/incidents", params={"response_status": "resolved"}).json()["total"] == 1
    assert c.post(f"{base}/incidents", json={"title": " ", "description": "x"}).status_code == 422
    assert got["investigation_status"] == "done" and "status" not in got and "cancel_requested" not in got
    assert c.get(f"/api/v1/projects/{2**70}/findings").status_code == 422
    assert c.get("/api/v1/projects/999/findings").json() == {"detail": "This project doesn't exist, or it was deleted."}
