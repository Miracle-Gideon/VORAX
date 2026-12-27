"""
VORAX audit logger: an append-only, line-delimited JSON record of every
authorization decision and module invocation. This is what makes the
authorization scope file more than a document on paper — every action
VORAX ever takes against a target is reconstructable from this log,
including every time the scope-gate said no.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal


class AuditLogger:
    def __init__(self, log_path: str | Path):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def _write(self, record: dict) -> None:
        record["timestamp"] = datetime.now(timezone.utc).isoformat()
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, default=str) + "\n")

    def log_decision(
        self,
        *,
        engagement_id: str,
        actor: Literal["human", "agent"],
        action: str,
        target: str,
        allowed: bool,
        reason: str = "",
    ) -> None:
        self._write(
            {
                "type": "authorization_decision",
                "engagement_id": engagement_id,
                "actor": actor,
                "action": action,
                "target": target,
                "allowed": allowed,
                "reason": reason,
            }
        )

    def log_module_run(
        self,
        *,
        engagement_id: str,
        actor: Literal["human", "agent"],
        module: str,
        target: str,
        finding_ids: list[str],
    ) -> None:
        self._write(
            {
                "type": "module_run",
                "engagement_id": engagement_id,
                "actor": actor,
                "module": module,
                "target": target,
                "finding_ids": finding_ids,
            }
        )

    def read_all(self) -> list[dict]:
        """Convenience for the GUI's audit view and the report module."""
        if not self.log_path.exists():
            return []
        with self.log_path.open("r", encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]
