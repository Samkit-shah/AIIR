"""Command line: serve the web app, ingest files, analyse and investigate."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .config import ConfigError, load_settings
from .db import Store


def _store() -> Store:
    return Store(load_settings().db_path)


def _project(store: Store, name_or_id: str) -> dict:
    p = store.get_project(int(name_or_id)) if name_or_id.isdecimal() and len(name_or_id) < 19 else None
    p = p or store.project_by_name(name_or_id)
    if not p:
        sys.exit(f"No project {name_or_id!r}. Create one with: aiir project create NAME")
    return p


def _client(args: argparse.Namespace) -> Any | None:
    from .llm import choose_client

    return None if args.offline else choose_client(None, load_settings().llm_enabled)


def cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    from .web.app import create_app

    settings = load_settings()
    settings.check_exposure(args.host)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    uvicorn.run(create_app(settings), host=args.host, port=args.port, log_level="info", server_header=False,
                timeout_graceful_shutdown=5)


def cmd_project(args: argparse.Namespace) -> None:
    store = _store()
    if args.action == "create":
        if not args.name:
            sys.exit("Give the project a name: aiir project create NAME")
        p = store.create_project(args.name)
        print(f"Created project {p['id']} ({p['name']})\nIngest token: {p['ingest_token']}")
    else:
        for p in store.list_projects():
            print(f"{p['id']:>3}  {p['name']:<30} sessions={p['session_count']} open_findings={p['open_finding_count']} "
                  f"incidents={p['incident_count']}" + (f"  token={p['ingest_token']}" if args.show_tokens else ""))


def cmd_ingest(args: argparse.Namespace) -> None:
    from .ingest import Ingestor

    store = _store()
    ingestor = Ingestor(store, load_settings().redact_secrets)
    p = _project(store, args.project)
    skipped = 0
    paths: list[Path] = []
    for raw in args.paths:
        path = Path(raw).expanduser()
        paths += sorted(path.rglob("*.jsonl")) + sorted(path.rglob("*.json")) if path.is_dir() else [path]
    for path in paths:
        try:
            result = ingestor.file(p["id"], path.read_bytes(), path.name)
            print(f"{path}: {result['format']}, {result['sessions']} session(s), {result['events']} new event(s)")
        except Exception as exc:  # keep going over a directory
            print(f"{path}: skipped ({exc})", file=sys.stderr)
            skipped += 1
    if paths and skipped == len(paths):
        sys.exit("Nothing was ingested.")


def cmd_analyze(args: argparse.Namespace) -> None:
    from .analysis import analyze_sessions
    from .llm import explain_error

    store = _store()
    p = _project(store, args.project)
    sessions = store.list_sessions(p["id"]) if args.all else store.sessions_needing_analysis(p["id"])
    if not sessions:
        print("Nothing new to analyse. Use --all to read every session again.")
    try:
        results = analyze_sessions(store, sessions, _client(args), load_settings().anthropic_model)
    except Exception as exc:
        sys.exit(f"aiir: {explain_error(exc)}")
    for r in results:
        print(f"session {r['session_id']}: {r['decisions']} decisions, {r['findings']} findings ({r['mode']})")


def cmd_investigate(args: argparse.Namespace) -> None:
    from .agent import InvestigationCancelled, run_incident
    from .agent.report import to_markdown

    logging.basicConfig(level=logging.WARNING, format="%(message)s")  # progress is echoed below
    store = _store()
    p = _project(store, args.project)
    if args.incident:
        iid = args.incident
    else:
        if not args.title or not args.description:
            sys.exit("Give --incident ID, or --title and --description for a new incident.")
        iid = store.create_incident(p["id"], args.title, args.description)
    incident = store.get_incident(iid)
    if not incident or incident["project_id"] != p["id"]:
        sys.exit(f"Project {p['name']!r} has no incident {iid}.")
    client = _client(args)
    if not store.begin_run(iid):
        sys.exit(f"Incident {iid} is already being investigated.")
    marks = {"step": "==", "think": "..", "note": "  ", "tool": " >", "result": " <", "done": "OK", "error": "!!"}
    logging.getLogger("aiir").setLevel(logging.CRITICAL)
    try:
        report = run_incident(store, iid, client, load_settings().anthropic_model,
                              echo=lambda kind, text: print(f"{marks.get(kind, '  ')} {text}", file=sys.stderr, flush=True))
    except KeyboardInterrupt:
        store.fail_run(iid, "Stopped from the command line.")
        sys.exit(130)
    except (InvestigationCancelled, Exception):
        sys.exit(1)  # the reason was echoed above
    inc = store.get_incident(iid) or incident
    print(json.dumps(report, indent=2) if args.json else to_markdown(inc, report, store.list_actions(iid), store.list_notes(iid)))


def cmd_demo(args: argparse.Namespace) -> None:
    from .demo import load_demo

    store = _store()
    p = load_demo(store, redact_secrets=load_settings().redact_secrets)
    print(f"Demo project {p['id']} loaded with {len(store.list_sessions(p['id']))} sessions and "
          f"{len(store.list_incidents(p['id']))} incidents.")
    for i in store.list_incidents(p["id"]):
        print(f"  incident {i['id']}: {i['title']}")
    print(f"Investigate one with: aiir investigate {p['id']} --incident <id>")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="aiir", description="Decision-level incident response for AI agents.")
    ap.add_argument("--version", action="version", version=f"aiir {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="run the web app and OTLP receiver")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("project", help="create or list projects")
    s.add_argument("action", choices=["create", "list"])
    s.add_argument("name", nargs="?")
    s.add_argument("--show-tokens", action="store_true", help="include ingest tokens in the list")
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
    s.add_argument("--incident", type=int, help="existing incident id")
    s.add_argument("--title")
    s.add_argument("--description")
    s.add_argument("--json", action="store_true")
    s.add_argument("--offline", action="store_true")
    s.set_defaults(fn=cmd_investigate)

    s = sub.add_parser("demo", help="load the demo project")
    s.set_defaults(fn=cmd_demo)

    args = ap.parse_args(argv)
    try:
        args.fn(args)
    except ConfigError as exc:
        sys.exit(f"aiir: {exc}")


if __name__ == "__main__":
    main()
