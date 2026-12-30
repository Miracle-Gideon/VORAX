"""
HttpxAdapter — Recon stage, Sites layer. Tier 1 (agent-callable).

Probes a hostname for a live HTTP(S) service and basic fingerprinting
(status code, title, web server, detected tech). A single HTTP
request per probe — read-only, same safety category as the rest of
recon.
"""

from __future__ import annotations

import json

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity


def parse_httpx_jsonl(stdout: str) -> list[dict]:
    """httpx -json prints one JSON object per probed host, one per line."""
    results = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            results.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return results


@register_adapter
class HttpxAdapter(BaseAdapter):
    meta = AdapterMeta(
        name="httpx",
        layer=Layer.SITES,
        stage=Stage.RECON,
        binary="httpx",
        free_tier=True,
        description="Probes a host for a live HTTP(S) service (httpx -json -silent -tech-detect).",
    )

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        stdout, stderr, code = await self._run_subprocess(
            "httpx", "-u", target, "-json", "-silent", "-tech-detect", timeout=60
        )
        records = parse_httpx_jsonl(stdout)

        if not records:
            return [
                Finding(
                    engagement_id=engagement_id,
                    source_module="httpx",
                    layer=Layer.SITES,
                    stage=Stage.RECON,
                    target=target,
                    in_scope=True,
                    severity=Severity.INFO,
                    title="No live HTTP service detected",
                    description=(stderr or "").strip()[:500],
                )
            ]

        findings = []
        for r in records:
            tech = ", ".join(r.get("tech", []) or [])
            title = f"Live HTTP service: {r.get('status_code', '?')} {r.get('title', '')}".strip()
            findings.append(
                Finding(
                    engagement_id=engagement_id,
                    source_module="httpx",
                    layer=Layer.SITES,
                    stage=Stage.RECON,
                    target=target,
                    in_scope=True,
                    severity=Severity.INFO,
                    title=title,
                    description=f"webserver={r.get('webserver', '')} tech={tech}".strip(),
                    evidence=r.get("url", target),
                )
            )
        return findings
