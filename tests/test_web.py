import json
import time

from fastapi.testclient import TestClient

from aiir import demo
from aiir.web.app import create_app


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
    assert r.status_code == 200 and "claude_code_transcript" in r.text and "Could not recognise" in r.text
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


def test_admin_password(store, settings):
    from dataclasses import replace

    c = make(store, replace(settings, admin_password="s3cret"))
    assert c.get("/").status_code == 401
    assert c.get("/", auth=("admin", "s3cret")).status_code == 200
    assert c.get("/healthz").status_code == 200
