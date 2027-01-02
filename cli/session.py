"""
CliSession — holds the state one CLI run accumulates: the loaded
scope, the orchestrator built from it, and every finding gathered this
session. Deliberately has zero Rich/prompt_toolkit dependency, so it
(and everything in commands.py that uses it) is fully testable without
those libraries installed — see cli/render.py and cli/shell.py for
where the actual display layer lives.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from core.audit import AuditLogger
from core.orchestrator import Orchestrator
from core.schemas.finding import Finding
from core.schemas.scope import ScopeFile


@dataclass
class CliSession:
    scope: ScopeFile | None = None
    orchestrator: Orchestrator | None = None
    findings: list[Finding] = field(default_factory=list)

    def load_scope(self, path: str) -> ScopeFile:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.scope = ScopeFile(**data)
        audit_path = Path(f"audit_{self.scope.engagement_id}.jsonl")
        self.orchestrator = Orchestrator(scope=self.scope, audit=AuditLogger(audit_path))
        return self.scope
