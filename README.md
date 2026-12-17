# AIIR: incident response for AI agents

When an AI agent ships a vulnerability, leaks a secret or follows a prompt injection, the question is not only *what* happened. It is **which decision caused it**: which human or agent chose what, on which assumption, and which later steps carried that choice forward without challenging it.

AIIR ingests telemetry and transcripts from Claude-based agents, finds the decisions inside them, and runs an incident-response agent (Claude) that traces an incident back to its root-cause decisions and tells you how to fix the code *and* the agent process.

```
 Claude API / Managed Agents ──OTLP traces──┐
 Claude Code / Agent SDK ─────OTLP logs/spans┤
 Claude Code transcripts (.jsonl) ──upload───┼─► normalise ─► detectors ─► decision extraction ─► IR agent ─► report
 claude.ai export (conversations.json) ──────┤     (events)     (symptoms)   (who chose what, why)   (Claude)
 Any agent (AIIR JSONL) ─────────────────────┘
```

**Full explainer:** [docs/explainer.html](docs/explainer.html) covers why AIIR exists, how it works and how it was built, with diagrams of the pipeline, storage and investigator loop and an interactive walk-through of a demo incident. GitHub shows HTML as source, so download it or open it from a local clone in a browser.

## What it does

* **Connects telemetry.** A per-project OTLP/HTTP endpoint that the Claude Console (API and Managed Agents tracing) and Claude Code can send to, plus uploads for session transcripts, claude.ai exports and OTLP files.
* **Normalises everything** into one event model: prompts, agent messages, reasoning, tool calls and results, permission decisions, subagent hand-offs.
* **Flags symptoms** with rule-based detectors: secrets in tool calls or output, prompt-injection pivots, risky commands, insecure code written by agents (SQL built from strings, auth removed, CSRF off, security tests disabled), and permission anomalies.
* **Extracts decisions.** Claude reads each session and lists every decision: who made it, the rationale, the alternatives, the assumptions it rests on, the artifacts it shaped, and its risk. Multi-agent builds are followed across delegations, so one agent's assumption that became another agent's "fact" is visible.
* **Investigates incidents.** Describe what went wrong. The IR agent searches the sessions, walks from the symptom back to the earliest decision that made it possible, scopes the blast radius, and writes a report: root-cause decisions with the flawed assumption and the counterfactual, the causal chain, a timeline with links into the evidence, and remediation for the code, for the agent process (CLAUDE.md rules, permission policies, hooks, review gates) and for detection.
* **Works offline.** Without an Anthropic key, heuristic decision extraction and a heuristic investigator still run, so the demo and tests need no credentials.

## Run it locally

Requires Python 3.11+.

```bash
git clone https://github.com/Samkit-shah/AIIR.git && cd AIIR
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Optional, for Claude-powered analysis. Without it AIIR runs in heuristic mode.
export ANTHROPIC_API_KEY=sk-ant-...

aiir demo                     # loads three demo incidents
aiir serve                    # http://127.0.0.1:8000
```

Open http://127.0.0.1:8000, open the **Demo** project, pick an incident and click **Run investigation**. Without a server key you can paste your own Anthropic API key into the incident form: it is used for that run only and never stored.

### With Docker

```bash
cp .env.example .env          # add ANTHROPIC_API_KEY if you have one
docker compose up --build     # http://localhost:8000
```

Data lives in the `aiir-data` volume (a single SQLite file).

### Tests

```bash
pytest -q
```

## Connect your telemetry

Create a project in the UI and open **Connect**. It shows the project's endpoint and ingest token, and these steps filled in.

**Claude API and Managed Agents.** In the Claude Console, go to Settings → OpenTelemetry → Add destination → Custom (admin role needed):

| Field | Value |
| --- | --- |
| OTLP endpoint URL | `https://<your-aiir-host>/otlp/<project-id>` (the Console appends `/v1/traces`) |
| Request headers | `Authorization` = `Bearer <ingest token>` |
| Span content | **Full content**. Root cause needs prompts and tool arguments. |

The Console only delivers to public HTTPS on port 443. For a local install, use a tunnel such as `cloudflared tunnel --url http://localhost:8000` and set `AIIR_PUBLIC_URL`.

**Claude Code and the Agent SDK.** Set in your shell or `~/.claude/settings.json` (`env`):

```bash
export CLAUDE_CODE_ENABLE_TELEMETRY=1
export OTEL_LOGS_EXPORTER=otlp
export OTEL_METRICS_EXPORTER=none
export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
export OTEL_EXPORTER_OTLP_ENDPOINT=https://<your-aiir-host>/otlp/<project-id>
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer <ingest token>"
export OTEL_LOG_USER_PROMPTS=1 OTEL_LOG_ASSISTANT_RESPONSES=1 OTEL_LOG_TOOL_DETAILS=1
# Optional beta spans with tool output:
export CLAUDE_CODE_ENHANCED_TELEMETRY_BETA=1 OTEL_TRACES_EXPORTER=otlp OTEL_LOG_TOOL_CONTENT=1
```

**Uploads** (UI or `aiir ingest <project> <files-or-dirs>`):

* Claude Code session transcripts: `~/.claude/projects/<project>/<session>.jsonl`. The richest source, including subagent hand-offs.
* claude.ai chats: Settings → Privacy → Export data, then `conversations.json`. claude.ai has no telemetry feed, so the export is the only route.
* OTLP trace or log files (JSON, JSON lines, or protobuf).
* AIIR JSONL for any other framework: one event per line with `session`, `ts`, `kind`, `actor`, `agent`, `name`, `text`, `data`.

## CLI

```bash
aiir project create "Checkout agents"         # prints the ingest token
aiir ingest "Checkout agents" ~/.claude/projects/my-repo/
aiir analyze "Checkout agents" [--all] [--offline]
aiir investigate "Checkout agents" --title "Key leaked" --description "..." [--json]
aiir investigate 1 --incident 3
aiir serve --host 0.0.0.0 --port 8000
```

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ANTHROPIC_API_KEY` | unset | Enables Claude decision extraction and investigations. `ant auth login` also works. |
| `AIIR_MODEL` | `claude-opus-5-5` | Model for extraction and investigation. |
| `AIIR_DB` | `aiir.db` | SQLite path. |
| `AIIR_PUBLIC_URL` | `http://localhost:8000` | Public base URL shown on the Connect page. |
| `AIIR_ADMIN_PASSWORD` | unset | If set, the web UI requires HTTP basic auth with this password. OTLP ingest always uses project tokens. |
| `AIIR_MAX_UPLOAD_MB` | `50` | Upload and OTLP body size limit. |

## How it is built

* `aiir/ingest`: OTLP decoding (protobuf and JSON, gzip) and mappers for each source into `aiir/models.py` events.
* `aiir/analysis`: detectors (`detectors.py`), decision extraction with Claude structured outputs or heuristics (`decisions.py`).
* `aiir/agent`: the investigator, a manual tool-use loop on the Messages API with read-only tools (`search_events`, `get_timeline`, `list_decisions`, `trace_artifact`, …) that ends with a schema-checked `submit_report`. Uses adaptive thinking and server-side refusal fallbacks. `offline.py` is the heuristic investigator.
* `aiir/web`: FastAPI app with the OTLP receiver and server-rendered pages.
* `aiir/demo.py`: three realistic scenarios in the real formats (two Claude Code transcripts, one Managed Agents OTLP trace).

Everything the agents wrote is treated as untrusted data: the investigator's prompt says so, and its tools are read-only.

## Limits and next steps

* Single-tenant: one deployment per team, optional password. Multi-tenant accounts are not built.
* SQLite suits one node and moderate volume. Move to Postgres for heavy OTLP traffic.
* The OTLP receiver keeps traces and logs; metrics are accepted and dropped.
* Next: link agent-written files to Git commits and CVE/SAST findings, and alert on high-risk decisions as they happen.
