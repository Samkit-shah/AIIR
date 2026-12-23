# Changelog

## Unreleased

### Added

* AIIR reads standard OpenTelemetry from any agent: spans and events that follow the GenAI conventions (`gen_ai.*`), and log events under a tool's own names, recognised by the fields they carry. Previously anything outside Claude's own format was dropped. Checked against telemetry exported by Codex 0.179.0, the OpenAI Agents SDK and the OpenAI Python SDK, using a stand-in model.

### Fixed

* A second copy of an event now fills in text the first one lacked, instead of being ignored.
* Session titles are shortened after redaction, so part of a credential can no longer be left in one.
* The investigation log counted every line of a decision as a separate decision. It now counts decisions, findings and events.

## 0.2.0

### Before you upgrade

* Back up the database. It is upgraded in place on first start.
* Listening on a network address now needs `AIIR_ADMIN_PASSWORD`. Set `AIIR_ALLOW_NO_AUTH=1` only if something else controls access. Docker Compose will not start without the password.
* Docker Compose publishes port 8000 to the local machine only. Use the `https` profile or your own proxy to reach it from elsewhere.
* Credentials are redacted as data arrives. Sessions stored by 0.1 keep whatever they already contain; delete and re-upload them to redact them.
* Python: `aiir.ingest` now exposes an `Ingestor` class in place of the loose ingest functions.

### Added

* Response workflow: action checklist, response log, contained and resolved states, Markdown export.
* Evidence verification: a report cannot cite events or decisions that do not exist.
* Response playbooks for each kind of finding, available to the investigator as a tool.
* Finding triage (acknowledged, false positive, resolved), decision search, and paging everywhere.
* Webhook alerts, a JSON API at `/api/v1`, a project settings page, and ingest token replacement.
* A record of every batch received, with the SHA-256 of the exact bytes.
* `aiir analyze` explains a rejected key and says when there is nothing new.
* Cancelling an investigation, and recovery of runs interrupted by a restart.

### Changed

* Browser sign-in with an expiring cookie and throttled password attempts. Scripts can still use basic auth.
* The ingest token is hidden on the Connect page until you ask for it.
* Live telemetry is analysed as it arrives.
* Tool calls in a session read as files and commands instead of escaped JSON.

### Security

* Content security policy, cross-site request checks, request size and decompression limits.
* The Docker image installs hashed, locked dependencies and runs without root or extra capabilities.

### Fixed

* Two analyses of the same session at once no longer lose or duplicate decisions.
* Late telemetry no longer hides events from the investigator, and its tools cannot reach another project.
* OTLP log files uploaded as protobuf are no longer mistaken for traces, and traces that span several lines of an OTLP file stay in one session.
