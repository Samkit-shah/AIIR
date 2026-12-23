# AIIR: incident response for AI agents

When an AI agent ships a vulnerability, leaks a secret or follows a prompt injection, the question is not only *what* happened. It is **which decision caused it**: which human or agent chose what, on which assumption, and which later steps carried that choice forward without challenging it.

That question gets harder as agents work in teams. Anthropic [reports](https://www.anthropic.com/institute/scaling-agents) that 72% of the agents on its most-used internal platform worked in teams of 10 or more in October 2026, and that in May an engineer would have needed over 10 workweeks to read what their agents write in one. OpenAI [reports](https://openai.com/index/how-agents-are-transforming-work/) that Codex accounts for 99.8% of the output tokens generated inside OpenAI each week. Nobody can follow that much work by reading it. AIIR is one way to see what passed between the agents: it follows each decision and assumption from one agent to the next, so you can find where a guess became a fact.

AIIR ingests OpenTelemetry from any AI agent, plus Claude transcripts, finds the decisions inside them, and runs an incident-response agent (Claude) that traces an incident back to its root-cause decisions and tells you how to fix the code *and* the agent process.

```
 Any agent (gen_ai.*) ─OTLP traces/logs──────┐
 Claude API / Managed Agents ──OTLP traces──┤
 Claude Code / Agent SDK ─────OTLP logs/spans┤
 Claude Code transcripts (.jsonl) ──upload───┼─► normalise ─► detectors ─► decision extraction ─► IR agent ─► report
 claude.ai export (conversations.json) ──────┤     (events)     (symptoms)   (who chose what, why)   (Claude)
 Any agent (AIIR JSONL) ─────────────────────┘
```

**Full explainer:** [docs/explainer.html](docs/explainer.html) covers why AIIR exists, how it works and how it was built, with diagrams of the pipeline, storage and investigator loop and an interactive walk-through of a demo incident. GitHub shows HTML as source, so download it or open it from a local clone in a browser.

## What it does

* **Connects telemetry.** A per-project OTLP/HTTP endpoint that any OpenTelemetry exporter can send to, including the Claude Console (API and Managed Agents tracing) and Claude Code, plus uploads for session transcripts, claude.ai exports and OTLP files.
* **Normalises everything** into one event model: prompts, agent messages, reasoning, tool calls and results, permission decisions, subagent hand-offs.
* **Flags symptoms** with rule-based detectors: secrets in tool calls or output, prompt-injection pivots, risky commands, insecure code written by agents (SQL built from strings, auth removed, CSRF off, security tests disabled), and permission anomalies.
* **Extracts decisions.** Claude reads each session and lists every decision: who made it, the rationale, the alternatives, the assumptions it rests on, the artifacts it shaped, and its risk. Multi-agent builds are followed across delegations, so one agent's assumption that became another agent's "fact" is visible.
* **Investigates incidents.** Describe what went wrong. The IR agent searches the sessions, walks from the symptom back to the earliest decision that made it possible, scopes the blast radius, and writes a report: root-cause decisions with the flawed assumption and the counterfactual, the causal chain, a timeline with links into the evidence, and remediation for the code, for the agent process (CLAUDE.md rules, permission policies, hooks, review gates) and for detection.
* **Checks its own evidence.** Every event and decision a report cites is looked up in the stored telemetry. A report that cites something that does not exist is sent back, and any reference that still cannot be verified is removed and counted on the page.
* **Runs the response.** Each report becomes a checklist: contain now, fix the code, stop agents repeating it, catch it next time. Track actions, keep a response log, mark the incident contained or resolved, copy the agent rules into CLAUDE.md, and export the lot as Markdown. Every finding opens with first response steps.
* **Does not become a second copy of the leak.** Credentials are replaced with a fingerprint before anything is stored. The same credential always has the same fingerprint, so an investigation can still follow it from place to place.
* **Alerts.** New findings and finished investigations can go to a Slack incoming webhook or any URL that accepts JSON.
* **Works offline.** Without an Anthropic key, keyword rules extract decisions and a rules-only investigator still runs. Its reports are leads, not conclusions, and say so.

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
cp .env.example .env          # set AIIR_ADMIN_PASSWORD, and ANTHROPIC_API_KEY if you have one
docker compose up --build     # http://localhost:8000
```

Data lives in the `aiir-data` volume (a single SQLite file). The port is published to your own machine only.

### On a server

Point a domain at the machine, set `AIIR_DOMAIN=aiir.example.com` and `AIIR_PUBLIC_URL=https://aiir.example.com` in `.env`, then:

```bash
docker compose --profile https up -d --build
```

Caddy fetches the TLS certificate. AIIR refuses to listen on a network address without a password, because it stores prompts, code and tool output.

**Back up** with SQLite's online backup, which is safe while AIIR runs:

```bash
docker compose exec aiir python -c "import sqlite3; sqlite3.connect('/data/aiir.db').backup(sqlite3.connect('/data/backup.db'))"
docker compose cp aiir:/data/backup.db ./aiir-backup.db
```

**Upgrade** by pulling and rebuilding. The database is upgraded when AIIR starts, and investigations still running from the command line are marked as interrupted. Take a backup first: an older version cannot open an upgraded file safely.

### Checks

```bash
pytest -q && ruff check . && mypy
uv pip compile pyproject.toml --universal --python-version 3.11 --generate-hashes -o requirements.lock   # after changing dependencies
```

CI runs these on Python 3.11 to 3.13, audits the locked dependencies, and builds and starts the Docker image.

## Connect your telemetry

Create a project in the UI and open **Connect**. It shows the project's endpoint and ingest token, and these steps filled in.

**Any agent, with OpenTelemetry.** AIIR reads the OpenTelemetry [GenAI conventions](https://github.com/open-telemetry/semantic-conventions-genai) (`gen_ai.*`) on spans and log events, whichever model or framework sends them:

```bash
export OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf
export OTEL_EXPORTER_OTLP_ENDPOINT=https://<your-aiir-host>/otlp/<project-id>
export OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer <ingest token>"
```

* Turn on message content in your instrumentation. It is off by default, and without it there are no decisions to find.
* Set `gen_ai.conversation.id` or `session.id` to keep a conversation together. Otherwise each trace is its own session.
* Events under a tool's own names are read by the fields they carry: a prompt, a tool name, a decision, an error. Any other event is kept when it belongs to a session. Per-chunk streaming events are skipped.
* Send a conversation id from the first span. If it only arrives later, what came before stays in a session of its own. If a sub-agent's spans arrive before its caller's, its prompt is shown as human and marked `caller_not_seen`.

Codex is one such tool. In `~/.codex/config.toml`:

```toml
[otel]
log_user_prompt = true

[otel.exporter."otlp-http"]
endpoint = "https://<your-aiir-host>/otlp/<project-id>/v1/logs"
protocol = "binary"

[otel.exporter."otlp-http".headers]
Authorization = "Bearer <ingest token>"
```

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
* AIIR JSONL for agents without OpenTelemetry: one event per line with `session`, `ts`, `kind`, `actor`, `agent`, `name`, `text`, `data`.

## CLI

```bash
aiir project create "Checkout agents"         # prints the ingest token
aiir ingest "Checkout agents" ~/.claude/projects/my-repo/
aiir analyze "Checkout agents" [--all] [--offline]
aiir investigate "Checkout agents" --title "Key leaked" --description "..." [--json]
aiir investigate 1 --incident 3
aiir serve --host 0.0.0.0 --port 8000
```

## JSON API

Projects, sessions, findings, decisions and incidents are at `/api/v1`, with HTTP basic auth (any username, the admin password). Lists return `items`, `total`, `limit` and `offset`.

```bash
curl -u admin:$AIIR_ADMIN_PASSWORD "$AIIR/api/v1/projects/1/findings?severity=critical"
curl -u admin:$AIIR_ADMIN_PASSWORD -H 'content-type: application/json' \
  -d '{"title": "Key leaked", "description": "..."}' "$AIIR/api/v1/projects/1/incidents"
curl -u admin:$AIIR_ADMIN_PASSWORD -X POST "$AIIR/api/v1/projects/1/incidents/4/investigations"
```

The full schema is at `/api/openapi.json`. `GET /healthz` needs no password.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ANTHROPIC_API_KEY` | unset | Enables Claude decision extraction and investigations. |
| `AIIR_MODEL` | `claude-opus-5-5` | Model for extraction and investigation. |
| `AIIR_DB` | `aiir.db` | SQLite path. |
| `AIIR_PUBLIC_URL` | `http://localhost:8000` | Public base URL shown on the Connect page. |
| `AIIR_ADMIN_PASSWORD` | unset | Password for the web UI and JSON API. Required to listen on anything but this machine. OTLP ingest always uses project tokens. |
| `AIIR_ALLOW_NO_AUTH` | `0` | Set to `1` to listen on a network without a password, when something else controls access. |
| `AIIR_SESSION_HOURS` | `12` | How long a browser stays signed in. |
| `AIIR_REDACT_SECRETS` | `1` | Replace credentials with fingerprints before storing anything. |
| `AIIR_WEBHOOK_URL` | unset | Slack incoming webhook, or any URL that accepts a JSON POST. |
| `AIIR_ALERT_SEVERITY` | `high` | Lowest finding severity that sends an alert. |
| `AIIR_MAX_UPLOAD_MB` | `50` | Upload and OTLP body size limit. |

## How it is built

* `aiir/ingest`: OTLP decoding (protobuf and JSON, gzip) and mappers for each source into `aiir/models.py` events.
* `aiir/analysis`: detectors (`detectors.py`), decision extraction with Claude structured outputs or heuristics (`decisions.py`).
* `aiir/agent`: the investigator, a manual tool-use loop on the Messages API with read-only tools (`search_events`, `get_timeline`, `list_decisions`, `trace_artifact`, …) that ends with a schema-checked `submit_report`. Uses adaptive thinking and server-side refusal fallbacks. `offline.py` is the heuristic investigator.
* `aiir/playbooks.py`, `aiir/redact.py`, `aiir/notify.py`: first response steps, credential fingerprints, webhook alerts.
* `aiir/db.py`, `aiir/schema.py`: all SQL, and the versioned migrations.
* `aiir/jobs.py`: background analysis and investigations, with cancellation and recovery after a restart.
* `aiir/web`: FastAPI app with the OTLP receiver, server-rendered pages, the JSON API and sign-in.
* `aiir/demo.py`: three realistic scenarios in the real formats (two Claude Code transcripts, one Managed Agents OTLP trace).

Everything the agents wrote is treated as untrusted data: the investigator's prompt says so, and its tools are read-only. See [SECURITY.md](SECURITY.md) for the security model and [CHANGELOG.md](CHANGELOG.md) for what changed.

## Limits and next steps

* Single-tenant: one deployment and one shared password per team. There are no user accounts, so the response log does not record who wrote a note.
* AIIR recommends containment steps. It does not revoke keys or change your systems.
* Redaction covers known credential formats and applies to data as it arrives. Data stored by 0.1 is not rewritten.
* SQLite suits one node and moderate volume. Move to Postgres for heavy OTLP traffic.
* The OTLP receiver keeps traces and logs; metrics are accepted and dropped.
* Next: link agent-written files to Git commits and CVE/SAST findings, and user accounts.

## Licence

AIIR is released under the [MIT License](LICENSE). The bundled fonts, Instrument Sans and IBM Plex Mono, keep their own [SIL Open Font License](aiir/web/static/fonts).
