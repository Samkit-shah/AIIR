# Security

## Reporting a problem

Please tell the repository owner privately, or use GitHub private vulnerability reporting if it is enabled here. Do not open a public issue.

## What AIIR protects

AIIR stores prompts, code, tool output and incident reports. Treat its database like production logs.

| Risk | What AIIR does |
| --- | --- |
| Someone reaches the web UI | One shared password, signed expiring cookies, throttled attempts. Refuses to listen on a network without a password. |
| Another site drives a signed-in browser | Cross-site requests are rejected, cookies are `SameSite=Lax`, pages cannot be framed. |
| Stored agent output attacks the reader | Templates escape everything, and the content security policy allows scripts only from AIIR itself. |
| Telemetry carries live credentials | Known credential formats are replaced with keyed fingerprints before storage, including in detector results. |
| A leaked ingest token | It can only send data to one project. Replace it on the Connect page. |
| Oversized or compressed bodies | Limits on request size and on decompressed size. |
| Prompt injection aimed at the investigator | Its tools only read, only within the incident's project. Its report must match a schema and every cited reference is checked. |

## What it does not do

* There are no user accounts or roles. Everyone with the password sees every project.
* The database is not encrypted at rest. Use an encrypted disk.
* Redaction recognises known formats. A password in plain prose can still be stored.
* With an Anthropic key set, session content is sent to the Claude API for analysis.
* An investigator that reads hostile text can still be misled in its conclusions. Read the evidence before acting on a report.
