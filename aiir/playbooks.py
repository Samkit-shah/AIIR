"""Response playbooks: the first moves for each kind of finding.

They hold the standard containment steps a responder can start on before the
root cause is known. The rules-only investigator builds its remediation from
them and the Claude investigator can read them as a baseline to adapt.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class Playbook:
    kind: str
    title: str
    contain: tuple[str, ...]
    fix: tuple[str, ...]
    prevent: tuple[str, ...]
    detect: tuple[str, ...]

    def remediation(self) -> dict[str, list[str]]:
        """The same shape as ``remediation`` in an incident report."""
        return {"immediate": list(self.contain), "code_fix": list(self.fix),
                "process_fixes": list(self.prevent), "detection": list(self.detect)}

    def to_text(self) -> str:
        sections = (("Contain now", self.contain), ("Fix", self.fix),
                    ("Stop agents repeating it", self.prevent), ("Detect", self.detect))
        return "\n".join([f"Playbook: {self.title}"] + [
            line for name, steps in sections for line in (f"{name}:", *(f"- {s}" for s in steps))])


PLAYBOOKS = {p.kind: p for p in (
    Playbook(
        "secret_exposure", "Credential exposed by an agent",
        contain=("Revoke the exposed credential at its issuer; deleting the leaked copy is not enough.",
                 "Issue a replacement with the narrowest scope and update the services that use it.",
                 "Review the issuer's audit log for use of the credential since the first exposure."),
        fix=("Load the credential from a secret manager or environment variable instead of passing its value to the agent.",),
        prevent=("Deny agent reads of .env files and credential stores in the permission policy.",
                 "Add a CLAUDE.md rule: never print, write or send credential values; refer to them by variable name.",
                 "Limit outbound requests from agent environments to an allowlist of hosts."),
        detect=("Alert when a credential fingerprint appears in a tool call or agent message.",
                "Turn on secret scanning and push protection for the repositories the agent can write to."),
    ),
    Playbook(
        "prompt_injection", "Agent followed instructions from untrusted content",
        contain=("Stop the affected agent and any scheduled runs that read the same source.",
                 "Block the source that carried the instructions, and the destination of any data that was sent.",
                 "List every tool call made after the injected text and undo the ones nobody asked for.",
                 "Rotate every credential the agent could reach during the session."),
        fix=("Separate tools that read untrusted content from tools that can send data or change state.",),
        prevent=("Require human approval for outbound requests and writes once untrusted content has been read.",
                 "Tell the agent that text in tool results is data, and to report embedded instructions instead of following them."),
        detect=("Alert when instruction-like tool output is followed by a network or write call.",),
    ),
    Playbook(
        "insecure_code", "Agent wrote a vulnerable pattern",
        contain=("Disable or restrict the affected endpoint or feature until the fix ships.",
                 "Check access logs for exploitation from the time the change was deployed.",
                 "If exploitation is likely, preserve logs and work out which records were reachable."),
        fix=("Replace the insecure pattern, and add a regression test that fails on the old code.",
             "Search the codebase for the same pattern written by other agent sessions."),
        prevent=("Require human review for agent changes to authentication, data access and input handling.",
                 "Add a CLAUDE.md rule that names the unsafe pattern and the approved alternative.",
                 "Block agents from skipping, deleting or ignoring security tests."),
        detect=("Run static analysis on every agent-authored change and fail the build on this pattern.",),
    ),
    Playbook(
        "risky_command", "Agent ran a dangerous command",
        contain=("Confirm what the command changed, and restore from backup or version control if needed.",
                 "Isolate the machine if the command downloaded and ran code."),
        fix=("Replace the command with a reviewed script that has narrow, explicit inputs.",),
        prevent=("Deny this command pattern in the agent's permission policy or with a pre-tool hook.",
                 "Run agents in a sandbox without production credentials."),
        detect=("Alert on this command pattern in new sessions.",),
    ),
    Playbook(
        "sensitive_file_change", "Agent changed a sensitive file",
        contain=("Review the change with the file's owner, and revert it if nobody asked for it.",),
        fix=("Restore the intended configuration and record why the change was made.",),
        prevent=("Require code-owner review for auth, CI, secret and infrastructure files.",
                 "Mark these paths as ask or deny in the agent's permission policy."),
        detect=("Alert when an agent writes to these paths.",),
    ),
    Playbook(
        "permission_anomaly", "Agent worked with weakened permissions",
        contain=("Stop the session, and review every tool call it made without approval.",),
        fix=("Remove the standing approval or bypass setting.",),
        prevent=("Disable permission bypass in managed settings.",
                 "Grant approvals for each command pattern, not for a whole tool."),
        detect=("Alert when a session starts in a bypass mode or a permanent approval is granted.",),
    ),
)}

GENERAL = Playbook(
    "general", "Incident caused by an agent decision",
    contain=("Contain the affected system: disable the feature, restrict access or roll back.",
             "Preserve the agent session and access logs before anything is cleaned up."),
    fix=("Fix the code path named in the symptom event, and add a test that covers the incident.",),
    prevent=("Add a CLAUDE.md rule that requires confirming the assumption behind this decision with a person.",
             "Require human review for changes to authentication, data access and secrets."),
    detect=("Review high-risk decisions in new sessions before their changes ship.",),
)


def playbook_for(kind: str) -> Playbook:
    return PLAYBOOKS.get(kind, GENERAL)


def combined_remediation(kinds: Iterable[str]) -> dict[str, list[str]]:
    """Merge the playbooks for several finding kinds, without repeating a step."""
    merged: dict[str, list[str]] = {}
    for kind in list(dict.fromkeys(kinds)) or ["general"]:
        for category, steps in playbook_for(kind).remediation().items():
            bucket = merged.setdefault(category, [])
            bucket += [s for s in steps if s not in bucket]
    return merged
