"""
Report context — the data shape the Jinja2 template actually renders.
Plain dataclass, not Pydantic: this is purely an internal data-passing
object built from already-validated Finding/ScopeFile data, not
something ingested from an external boundary that needs its own
validation the way Finding/ScopeFile do.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from core.correlation import CorrelatedAsset
from core.schemas.finding import Finding


@dataclass
class ReportContext:
    client_name: str
    engagement_id: str
    authorized_by: str
    date_range: str
    domains: list[str]
    ip_ranges: list[str]
    excluded: list[str]
    stages_run: list[str]
    severity_counts: dict[str, int]
    top_findings: list[Finding]
    assets: list[CorrelatedAsset]
    out_of_scope_findings: list[Finding]
    tools_used: list[str] = field(default_factory=list)
    generated_at: datetime = field(default_factory=datetime.utcnow)
