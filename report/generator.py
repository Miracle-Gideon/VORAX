"""
VORAX report generator: builds a ReportContext from a ScopeFile plus
raw findings (scrubbing every finding first — see scrubber.py), then
renders it through the Jinja2 template into self-contained HTML, and
optionally converts that HTML to PDF via WeasyPrint.

Autoescaping is explicitly forced on, not left to extension-based
detection: finding titles/descriptions/evidence originate from SCANS
OF POTENTIALLY ADVERSARIAL TARGETS. A malicious target could embed
HTML/script content in a response (a page title, a banner, a ZAP
alert description pulled from actual page content) that ends up
verbatim in a Finding. Without escaping, that becomes live HTML/script
in the report the moment someone opens it in a browser — autoescaping
renders it as inert text instead.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from core.correlation import correlate
from core.enum_utils import enum_value
from core.schemas.finding import Finding
from core.schemas.scope import ScopeFile
from report.scrubber import scrub_finding
from report.schemas import ReportContext

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

TEMPLATE_DIR = Path(__file__).parent / "templates"


def _severity_rank(severity: str) -> int:
    try:
        return _SEVERITY_ORDER.index(severity)
    except ValueError:
        return len(_SEVERITY_ORDER)


def _normalize_enum_fields(finding: Finding) -> Finding:
    """Defensive normalization for template rendering. Finding's
    use_enum_values=True config SHOULD already store severity/stage/
    layer as plain strings rather than enum members — but the
    template calls str() on these for display (e.g. "{{ f.severity }}"),
    and str() of an enum member can render as "Severity.CRITICAL"
    instead of "critical" depending on how the value actually arrived
    here. Rather than trust that assumption holds in every code path,
    normalize explicitly right before anything touches the template."""
    updates = {}
    for field_name in ("severity", "stage", "layer"):
        value = getattr(finding, field_name)
        normalized = enum_value(value)
        if normalized != value:
            updates[field_name] = normalized
    return finding.model_copy(update=updates) if updates else finding


def build_report_context(
    scope: ScopeFile,
    findings: list[Finding],
    *,
    client_name: str,
    tools_used: list[str],
    top_n: int = 5,
) -> ReportContext:
    # Scrub FIRST, correlate/sort/summarize the scrubbed copies only —
    # an unscrubbed Finding must never reach anything downstream of this line.
    # Then normalize enum fields so the template always gets plain strings.
    scrubbed = [_normalize_enum_fields(scrub_finding(f)) for f in findings]
    result = correlate(scrubbed)

    severity_counts = {s: 0 for s in _SEVERITY_ORDER}
    for f in scrubbed:
        if f.in_scope:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    in_scope_sorted = sorted(
        (f for f in scrubbed if f.in_scope),
        key=lambda f: _severity_rank(f.severity),
    )
    top_findings = in_scope_sorted[:top_n]

    date_range = (
        f"{scope.valid_from.strftime('%b %d, %Y')} \u2013 {scope.valid_until.strftime('%b %d, %Y')}"
    )

    return ReportContext(
        client_name=client_name,
        engagement_id=scope.engagement_id,
        authorized_by=scope.authorized_by,
        date_range=date_range,
        domains=list(scope.targets.domains),
        ip_ranges=list(scope.targets.ip_ranges),
        excluded=list(scope.targets.excluded),
        stages_run=list(scope.allowed_stages),
        severity_counts=severity_counts,
        top_findings=top_findings,
        assets=result.assets,
        out_of_scope_findings=result.out_of_scope_findings,
        tools_used=sorted(set(tools_used)),
        generated_at=datetime.now(timezone.utc),
    )


def render_report_html(context: ReportContext) -> str:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=True,  # forced, not extension-detected — see module docstring
    )
    template = env.get_template("report.html.jinja2")
    return template.render(ctx=context)


def render_report_pdf(html: str) -> bytes:
    """Lazily imports WeasyPrint — a heavier, optional dependency (needs
    system libs: pango, cairo) only needed if you actually want a PDF
    rather than the self-contained HTML report."""
    from weasyprint import HTML

    return HTML(string=html).write_pdf()
