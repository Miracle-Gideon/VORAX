"""
VORAX correlation engine.

Merges findings from different adapters that are actually about the
same underlying asset, even though each tool names that asset
slightly differently — Nuclei wants a full URL, Nmap/Amass just a
bare hostname or IP. No single wrapped tool does this for you across
tools; it only becomes a real problem once you're combining several
the way this project does.

Scope note: only in_scope findings (set authoritatively by
core.orchestrator, never by an adapter itself) are merged into scored
assets. Out-of-scope findings are NOT silently dropped — they're kept
on CorrelationResult.out_of_scope_findings, since "we noticed this but
it's out of scope" is still useful operational awareness, just not
something the report should present as part of the authorized attack
surface.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from core.schemas.finding import Finding

_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def normalize_target(raw: str) -> str:
    """Reduce a target string to a canonical host identifier, stripping
    scheme/path/port, so findings from different adapters about the
    same asset merge even though each tool names it differently.

    Known limitation: a bare, unbracketed IPv6 address is left as-is
    (ambiguous to split on ':' without brackets) — a bracketed IPv6
    literal (e.g. "[2001:db8::1]:8080") IS handled correctly.
    """
    s = raw.strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/", 1)[0]
    s = s.split("?", 1)[0]

    if s.startswith("["):
        end = s.find("]")
        return s[1:end] if end != -1 else s

    first, sep, rest = s.partition(":")
    if sep and rest.isdigit() and (_IPV4_RE.match(first) or ":" not in first):
        return first  # "host:port" or "ipv4:port" -> drop the port

    return s


@dataclass
class CorrelatedAsset:
    canonical_target: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def raw_targets(self) -> set[str]:
        """The original, pre-normalization target strings adapters reported —
        kept for transparency in the report/GUI (e.g. shows both
        "shop.acme.com" and "https://shop.acme.com/admin" led here)."""
        return {f.target for f in self.findings}

    @property
    def sources(self) -> set[str]:
        return {f.source_module for f in self.findings}

    @property
    def highest_severity(self) -> str:
        return max((f.severity for f in self.findings), key=lambda s: _SEVERITY_RANK[s])


@dataclass
class CorrelationResult:
    assets: list[CorrelatedAsset]
    out_of_scope_findings: list[Finding]


def correlate(findings: list[Finding]) -> CorrelationResult:
    in_scope = [f for f in findings if f.in_scope]
    out_of_scope = [f for f in findings if not f.in_scope]

    grouped: dict[str, list[Finding]] = defaultdict(list)
    for f in in_scope:
        grouped[normalize_target(f.target)].append(f)

    assets = [
        CorrelatedAsset(canonical_target=key, findings=group) for key, group in grouped.items()
    ]
    assets.sort(key=lambda a: _SEVERITY_RANK[a.highest_severity], reverse=True)

    return CorrelationResult(assets=assets, out_of_scope_findings=out_of_scope)
