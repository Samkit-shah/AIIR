"""Check an investigator's report against the stored telemetry.

A forensic report is only as good as its citations, and a model can cite an
event that does not exist. Every reference is checked before a report is
accepted; the investigator gets a chance to correct it, and anything still
unsupported is removed and disclosed.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

from ..db import Store

CITING_SECTIONS = ("timeline", "causal_chain", "root_cause_decisions")


@dataclass
class EvidenceCheck:
    report: dict[str, Any]  # cleaned copy: bad references zeroed, timestamps taken from the events
    cited: int = 0
    problems: list[str] = field(default_factory=list)

    @property
    def verified(self) -> int:
        return self.cited - len(self.problems)

    def summary(self) -> dict[str, Any]:
        return {"cited": self.cited, "verified": self.verified, "removed": self.problems}


def check_evidence(store: Store, project_id: int, report: dict[str, Any]) -> EvidenceCheck:
    """Verify every event and decision reference in ``report``. Zero means "none" and is not a citation."""
    check = EvidenceCheck(copy.deepcopy(report))
    lookups = {"event_id": ("e", store.get_event), "decision_id": ("d", store.get_decision)}
    for section in CITING_SECTIONS:
        for position, item in enumerate(check.report.get(section) or [], start=1):
            for key, (prefix, get) in lookups.items():
                ref = item.get(key)
                if not ref:
                    continue
                check.cited += 1
                row = get(ref)
                if row is None or row["project_id"] != project_id:
                    check.problems.append(f"{section} item {position} cites {prefix}{ref}, which does not exist in this project")
                    item[key] = 0
                elif key == "event_id" and "ts" in item:
                    item["ts"] = row["ts"]
    return check


def gaps(report: dict[str, Any]) -> list[str]:
    """Conclusions the report states without the support they need."""
    out = []
    roots = report.get("root_cause_decisions") or []
    if not roots and report.get("confidence") != "low":
        out.append("no root-cause decision is named, yet confidence is not low")
    out += [f"root-cause decision {i} cites no event" for i, r in enumerate(roots, start=1) if not r.get("event_id")]
    return out
