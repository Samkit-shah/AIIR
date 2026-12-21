"""Reading a tool call event: which file or command it touched, and how to show it to a person."""

from __future__ import annotations

from typing import Any

WRITE_TOOLS = frozenset({"write", "edit", "multiedit", "create_file", "write_file", "str_replace_based_edit_tool", "str_replace_editor",
                         "apply_patch", "notebookedit"})
SHELL_TOOLS = frozenset({"bash", "shell", "terminal", "run_command", "execute_command", "powershell"})


def tool_name(ev: dict[str, Any]) -> str:
    return str(ev.get("name") or "").lower()


def arguments(ev: dict[str, Any]) -> Any:
    """The recorded arguments: usually a dict, sometimes plain text, or None."""
    data = ev.get("data")
    return data.get("arguments") if isinstance(data, dict) else None


def file_path(ev: dict[str, Any]) -> str | None:
    data, args = ev.get("data"), arguments(ev)
    path = data.get("file_path") if isinstance(data, dict) else None
    if not path and isinstance(args, dict):
        path = args.get("file_path") or args.get("path")
    return str(path) if path else None


def command(ev: dict[str, Any]) -> str | None:
    args = arguments(ev)
    value = args.get("command") if isinstance(args, dict) else None
    return str(value) if value else None


def headline(ev: dict[str, Any], limit: int = 200) -> str:
    """One line for a report: ``Write /app/admin.py``, ``Bash: pytest -q``."""
    name = str(ev.get("name") or ev["kind"].replace("_", " "))
    if path := file_path(ev):
        return f"{name} {path}"
    return f"{name}: {' '.join((command(ev) or ev.get('text') or '').split())}"[:limit]


def readable(ev: dict[str, Any]) -> str:
    """The event's text, with a tool call's arguments laid out as lines instead of escaped JSON."""
    args = arguments(ev)
    if ev["kind"] != "tool_call" or not isinstance(args, dict) or not args:
        return ev.get("text") or ""
    lines = []
    for key, value in args.items():
        text = value if isinstance(value, str) else repr(value)
        lines.append(f"{key}:\n{text.rstrip()}" if "\n" in text else f"{key}: {text}")
    return "\n".join(lines)
