"""
The only file besides shell.py that imports Rich. Converts a
CommandResult's structured data into actual renderables. Kept
separate from commands.py on purpose — see that module's docstring.

Note: every adapter normalizes into the SAME Finding schema (that's
the entire point of Phase 1-2's normalization work), so this renders
ONE consistent findings table rather than a different column layout
per tool. A per-tool custom-column table would need each adapter's
raw, pre-normalization output again — which defeats why Finding
exists as a shared shape in the first place.
"""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from core.enum_utils import enum_value
from core.registry import get_adapter
from cli.commands import CommandResult

_SEVERITY_STYLE = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "green",
    "info": "dim",
}

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _severity_rank(sev: str) -> int:
    try:
        return _SEVERITY_ORDER.index(sev)
    except ValueError:
        return len(_SEVERITY_ORDER)


def render_findings_table(findings: list) -> Table:
    table = Table(title=f"Findings ({len(findings)})")
    table.add_column("Sev", width=9)
    table.add_column("Target", overflow="fold")
    table.add_column("Title", overflow="fold")
    table.add_column("CVE", width=16)

    for f in sorted(findings, key=lambda x: _severity_rank(enum_value(x.severity))):
        sev = enum_value(f.severity)
        style = _SEVERITY_STYLE.get(sev, "white")
        table.add_row(f"[{style}]{sev.upper()}[/{style}]", f.target, f.title, f.cve or "")
    return table


def render_modules_table(names: list[str]) -> Table:
    table = Table(title="Registered Adapters")
    table.add_column("Name")
    table.add_column("Layer")
    table.add_column("Stage")
    table.add_column("Tier")
    table.add_column("Description", overflow="fold")

    for name in names:
        reg = get_adapter(name)
        table.add_row(
            name,
            enum_value(reg.meta.layer),
            enum_value(reg.meta.stage),
            reg.tier.value,
            reg.meta.description,
        )
    return table


def render_assets_table(assets: list) -> Table:
    table = Table(title="Correlated Assets")
    table.add_column("Asset")
    table.add_column("Sources")
    table.add_column("Highest Severity")
    table.add_column("# Findings", width=10)

    for a in assets:
        sev = a.highest_severity
        style = _SEVERITY_STYLE.get(sev, "white")
        table.add_row(
            a.canonical_target,
            ", ".join(sorted(a.sources)),
            f"[{style}]{sev.upper()}[/{style}]",
            str(len(a.findings)),
        )
    return table


def render_result(result: CommandResult, console: Console) -> None:
    if result.message:
        console.print(result.message)
    if result.findings is not None:
        console.print(render_findings_table(result.findings))
    if result.modules is not None:
        console.print(render_modules_table(result.modules))
    if result.assets is not None:
        console.print(render_assets_table(result.assets))
