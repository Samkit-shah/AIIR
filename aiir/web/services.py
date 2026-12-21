"""What the route modules share: long-lived services and lookups that end in a 404."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import HTTPException, Path

from ..config import Settings
from ..db import Store
from ..ingest import Ingestor
from ..jobs import JobRunner

MAX_ID = 2**63 - 1  # the largest integer SQLite stores
Id = Annotated[int, Path(ge=1, le=MAX_ID)]


@dataclass(frozen=True)
class Services:
    settings: Settings
    store: Store
    ingestor: Ingestor
    jobs: JobRunner

    def project(self, pid: int) -> dict[str, Any]:
        return _found(self.store.get_project(pid), "project")

    def session(self, pid: int, sid: int) -> dict[str, Any]:
        return _in_project(self.store.get_session(sid), pid, "session")

    def finding(self, pid: int, fid: int) -> dict[str, Any]:
        return _in_project(self.store.get_finding(fid), pid, "finding")

    def incident(self, pid: int, iid: int) -> dict[str, Any]:
        return _in_project(self.store.get_incident(iid), pid, "incident")


def _found(row: dict[str, Any] | None, what: str) -> dict[str, Any]:
    if row is None:
        raise HTTPException(404, f"This {what} doesn't exist, or it was deleted.")
    return row


def _in_project(row: dict[str, Any] | None, pid: int, what: str) -> dict[str, Any]:
    return _found(row if row and row["project_id"] == pid else None, what)
