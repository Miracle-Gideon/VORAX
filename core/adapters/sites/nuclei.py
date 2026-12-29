"""
NucleiAdapter — Detect stage, Sites layer. Tier 1 (agent-callable).

Runs nuclei's template-based scanner against a single target URL.
Unlike Amass, this adapter evaluates the ONE target it was given —
it doesn't discover new hostnames — so its findings correctly inherit
in_scope=True from the already-validated target, the same situation
as Nmap.
"""

from __future__ import annotations

import json

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity

_SEVERITY_MAP = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


def parse_nuclei_jsonl(stdout: str) -> list[dict]:
    """nuclei -jsonl prints one JSON object per template match, one per line."""
    results = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            results.append(json.loads(line))
        except json.JSONDecodeError:
            continue  # nuclei occasionally interleaves non-JSON status lines even with -silent
    return results


@register_adapter
class NucleiAdapter(BaseAdapter):
    meta = AdapterMeta(
        name="nuclei",
        layer=Layer.SITES,
        stage=Stage.DETECT,
        binary="nuclei",
        free_tier=True,
        description="Template-based vulnerability scanning (nuclei -u <target> -jsonl -silent).",
    )

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        stdout, stderr, code = await self._run_subprocess(
            "nuclei", "-u", target, "-jsonl", "-silent", timeout=600
        )
        matches = parse_nuclei_jsonl(stdout)

        if not matches:
            return [
                Finding(
                    engagement_id=engagement_id,
                    source_module="nuclei",
                    layer=Layer.SITES,
                    stage=Stage.DETECT,
                    target=target,
                    in_scope=True,
                    severity=Severity.INFO,
                    title="nuclei scan completed with no template matches",
                    description=(stderr or "").strip()[:500],
                )
            ]

        findings = []
        for m in matches:
            info = m.get("info", {}) or {}
            severity_str = (info.get("severity") or "info").lower()
            classification = info.get("classification") or {}
            cve = classification.get("cve-id")
            if isinstance(cve, list):
                cve = cve[0] if cve else None

            findings.append(
                Finding(
                    engagement_id=engagement_id,
                    source_module="nuclei",
                    layer=Layer.SITES,
                    stage=Stage.DETECT,
                    target=target,
                    in_scope=True,
                    severity=_SEVERITY_MAP.get(severity_str, Severity.INFO),
                    title=info.get("name", m.get("template-id", "nuclei match")),
                    description=info.get("description", "") or "",
                    evidence=f"matched-at: {m.get('matched-at', target)}",
                    cve=cve,
                )
            )
        return findings
