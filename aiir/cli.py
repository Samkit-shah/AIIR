"""Command line: serve the web app, ingest files, analyse and investigate."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .config import load_settings
from .db import Store


def _store() -> Store:
    return Store(load_settings().db_path)


def _project(store: Store, name_or_id: str) -> dict:
    p = store.get_project(int(name_or_id)) if name_or_id.isdigit() else store.project_by_name(name_or_id)
    if not p:
        sys.exit(f"No project {name_or_id!r}. Create one with: aiir project create NAME")
    return p


def _client(args: argparse.Namespace):
    settings = load_settings()
    if getattr(args, "offline", False) or not settings.llm_enabled:
        return None
    from .agent import make_client

    return make_client()


def cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    from .web.app import create_app

    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")


def cmd_project(args: argparse.Namespace) -> None:
    store = _store()
    if args.action == "create":
        p = store.create_project(args.name)
        print(f"Created project {p['id']} ({p['name']})\nIngest token: {p['ingest_token']}")
    else:
        for p in store.list_projects():
            print(f"{p['id']:>3}  {p['name']:<30} sessions={p['session_count']} findings={p['finding_count']} "
                  f"incidents={p['incident_count']}  token={p['ingest_token']}")


def cmd_ingest(args: argparse.Namespace) -> None:
    from .ingest import ingest_file

    store = _store()
    p = _project(store, args.project)
    paths: list[Path] = []
    for raw in args.paths:
        path = Path(raw).expanduser()
        paths += sorted(path.rglob("*.jsonl")) + sorted(path.rglob("*.json")) if path.is_dir() else [path]
    for path in paths:
        try:
            result = ingest_file(store, p["id"], path.read_bytes(), path.name)
            print(f"{path}: {result['format']}, {result['sessions']} session(s), {result['events']} new event(s)")
        except Exception as exc:  # keep going over a directory
            print(f"{path}: skipped ({exc})")


def cmd_analyze(args: argparse.Namespace) -> None:
    from .analysis import analyze_pending

    store = _store()
    p = _project(store, args.project)
    if args.all:
        store.reset_analysis(p["id"])
    for r in analyze_pending(store, p["id"], _client(args), load_settings().anthropic_model):
        print(f"session {r['session_id']}: {r['decisions']} decisions, {r['findings']} findings ({r['mode']})")


def cmd_investigate(args: argparse.Namespace) -> None:
    from .agent import run_incident
    from .agent.report import to_markdown

    logging.basicConfig(level=logging.WARNING, format="%(message)s")  # progress is echoed below
    store = _store()
    p = _project(store, args.project)
    if args.incident:
        iid = int(args.incident)
    else:
        if not args.title or not args.description:
            sys.exit("Give --incident ID, or --title and --description for a new incident.")
        iid = store.create_incident(p["id"], args.title, args.description)
    store.clear_incident_log(iid)
    marks = {"step": "==", "think": "..", "note": "  ", "tool": " >", "result": " <", "done": "OK", "error": "!!"}
    report = run_incident(store, iid, _client(args), load_settings().anthropic_model,
                          echo=lambda kind, text: print(f"{marks.get(kind, '  ')} {text}", file=sys.stderr, flush=True))
    inc = store.get_incident(iid)
    print(json.dumps(report, indent=2) if args.json else to_markdown(inc, report))


def cmd_demo(args: argparse.Namespace) -> None:
    from .demo import load_demo

    store = _store()
    p = load_demo(store, client=_client(args), model=load_settings().anthropic_model)
    print(f"Demo project {p['id']} loaded with {len(store.list_sessions(p['id']))} sessions and "
          f"{len(store.list_incidents(p['id']))} incidents.")
    for i in store.list_incidents(p["id"]):
        print(f"  incident {i['id']}: {i['title']}")
    print(f"Investigate one with: aiir investigate {p['id']} --incident <id>")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="aiir", description="Decision-level incident response for AI agents.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the web app and OTLP receiver")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("project", help="create or list projects")
    s.add_argument("action", choices=["create", "list"])
    s.add_argument("name", nargs="?", default="Default")
    s.set_defaults(fn=cmd_project)

    s = sub.add_parser("ingest", help="ingest files or directories (Claude Code transcripts, OTLP, claude.ai export)")
    s.add_argument("project")
    s.add_argument("paths", nargs="+")
    s.set_defaults(fn=cmd_ingest)

    s = sub.add_parser("analyze", help="run detectors and decision extraction")
    s.add_argument("project")
    s.add_argument("--all", action="store_true", help="re-analyse every session, not only new ones")
    s.add_argument("--offline", action="store_true", help="use heuristics even if an API key is set")
    s.set_defaults(fn=cmd_analyze)

    s = sub.add_parser("investigate", help="investigate an incident and print the report")
    s.add_argument("project")
    s.add_argument("--incident", help="existing incident id")
    s.add_argument("--title")
    s.add_argument("--description")
    s.add_argument("--json", action="store_true")
    s.add_argument("--offline", action="store_true")
    s.set_defaults(fn=cmd_investigate)

    s = sub.add_parser("demo", help="load the demo project")
    s.add_argument("--offline", action="store_true", help="use heuristics even if an API key is set")
    s.set_defaults(fn=cmd_demo)

    args = ap.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
