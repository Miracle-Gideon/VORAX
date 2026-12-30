"""
SearchsploitAdapter — Detect stage, Enrichment layer. Tier 1.

Searches the local, offline Exploit-DB mirror for known public PoCs
matching a CVE id or a product/version string. This touches NO
network target at all — it's a text search against a local database
— which is exactly why touches_target=False on its meta: there is no
host for scope_gate to validate, only a search term.

This is the concrete mechanism behind "the agent can suggest which
tool would handle exploitation, but never execute it": the agent
(Tier 1 — this adapter is safe for it to call directly) runs this to
find what public PoC exists for a finding's CVE, and reports that
back. It never touches core.adapters.devices.metasploit itself, which
stays Tier 2 and out of the agent's import graph entirely.
"""

from __future__ import annotations

import json

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity


def parse_searchsploit_json(raw: str) -> list[dict]:
    """searchsploit --json <term> returns one object with a RESULTS_EXPLOIT list."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    return data.get("RESULTS_EXPLOIT", []) or []


@register_adapter
class SearchsploitAdapter(BaseAdapter):
    meta = AdapterMeta(
        name="searchsploit",
        layer=Layer.ENRICHMENT,
        stage=Stage.DETECT,
        binary="searchsploit",
        free_tier=True,
        description="Local offline Exploit-DB lookup by CVE or product/version string (searchsploit --json).",
        touches_target=False,  # the "target" here is a search term, not a host
    )

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        # `target` is the search term here (a CVE id or "product version"),
        # not a network host — consistent with touches_target=False above.
        stdout, stderr, code = await self._run_subprocess(
            "searchsploit", "--json", target, timeout=30
        )
        results = parse_searchsploit_json(stdout)

        if not results:
            return [
                Finding(
                    engagement_id=engagement_id,
                    source_module="searchsploit",
                    layer=Layer.ENRICHMENT,
                    stage=Stage.DETECT,
                    target=target,
                    in_scope=True,
                    severity=Severity.INFO,
                    title=f"No known public exploit found for '{target}'",
                )
            ]

        return [
            Finding(
                engagement_id=engagement_id,
                source_module="searchsploit",
                layer=Layer.ENRICHMENT,
                stage=Stage.DETECT,
                target=target,
                in_scope=True,
                severity=Severity.MEDIUM,  # a public PoC existing is itself a notable fact
                title=r.get("Title", "Exploit-DB entry"),
                description=f"Platform: {r.get('Platform', '')}, Type: {r.get('Type', '')}",
                evidence=f"EDB-ID {r.get('EDB-ID', '?')}, path: {r.get('Path', '')}",
            )
            for r in results
        ]
