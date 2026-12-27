"""
VORAX Core Schema: Finding

Canonical representation of a single result produced by any adapter,
at any stage (recon / detect / verify / exploit). Every adapter MUST
normalize its raw output into this shape before it enters the
orchestrator — this is what lets the correlation engine, the report
module, and the AI agent all speak one format without needing to know
about every individual tool's native output.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


class Layer(str, Enum):
    SITES = "sites"
    DEVICES = "devices"
    NETWORKS = "networks"
    ENRICHMENT = "enrichment"


class Stage(str, Enum):
    RECON = "recon"
    DETECT = "detect"
    VERIFY = "verify"
    EXPLOIT = "exploit"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Finding(BaseModel):
    """One normalized result from one adapter run."""

    id: str = Field(default_factory=lambda: f"f-{uuid4().hex[:8]}")
    engagement_id: str
    source_module: str                      # e.g. "nmap", "nuclei", "amass"
    layer: Layer
    stage: Stage
    target: str                             # host / domain / IP the finding concerns
    in_scope: bool                          # set ONLY by the scope-gate — never by an adapter
    severity: Severity = Severity.INFO
    title: str
    description: str = ""
    evidence: str = ""                      # non-destructive proof only — never raw exploit output
    cve: Optional[str] = None
    requires_human_signoff_for: list[Stage] = Field(
        default_factory=lambda: [Stage.EXPLOIT]
    )
    ai_summary: Optional[str] = None        # filled in later by the advisory agent, never the adapter
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("target")
    @classmethod
    def target_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("target must not be empty")
        return v.strip()

    model_config = {
        "use_enum_values": True,
    }
