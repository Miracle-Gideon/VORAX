"""
ShodanAdapter — Recon stage, Devices layer. Tier 1 (agent-callable).

Looks up a single IP's existing Shodan host record — read-only
enrichment against Shodan's own dataset, not a direct scan of the
target. The first adapter in this project that's API-based rather
than a CLI subprocess wrap, so its network call runs via
asyncio.to_thread() instead of BaseAdapter._run_subprocess().

Requires a Shodan API key. Free tier works but is query-credit
limited (see the free-tier notes from earlier in this build) — cache
responses at a higher layer if you're re-running against the same
hosts often.
"""

from __future__ import annotations

import asyncio
import os

import requests

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity


def parse_shodan_host(data: dict) -> list[dict]:
    """Extract one record per open port/service from a Shodan host lookup response."""
    records = []
    for entry in data.get("data", []) or []:
        cpe = entry.get("cpe") or []
        records.append(
            {
                "port": entry.get("port"),
                "transport": entry.get("transport", "tcp"),
                "product": entry.get("product", "") or "",
                "version": entry.get("version", "") or "",
                "cpe": cpe[0] if cpe else None,
            }
        )
    return records


@register_adapter
class ShodanAdapter(BaseAdapter):
    meta = AdapterMeta(
        name="shodan",
        layer=Layer.DEVICES,
        stage=Stage.RECON,
        binary=None,
        free_tier=True,
        description="Looks up an IP's existing Shodan host record (api.shodan.io/shodan/host/<ip>).",
    )

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        api_key = options.get("api_key") or os.environ.get("SHODAN_API_KEY")
        if not api_key:
            raise ValueError(
                "ShodanAdapter requires an API key — pass options['api_key'] "
                "or set the SHODAN_API_KEY environment variable."
            )

        def _fetch() -> dict:
            resp = requests.get(
                f"https://api.shodan.io/shodan/host/{target}",
                params={"key": api_key},
                timeout=30,
            )
            resp.raise_for_status()
            return resp.json()

        data = await asyncio.to_thread(_fetch)
        records = parse_shodan_host(data)

        if not records:
            return [
                Finding(
                    engagement_id=engagement_id,
                    source_module="shodan",
                    layer=Layer.DEVICES,
                    stage=Stage.RECON,
                    target=target,
                    in_scope=True,
                    severity=Severity.INFO,
                    title="No Shodan record found for this host",
                )
            ]

        return [
            Finding(
                engagement_id=engagement_id,
                source_module="shodan",
                layer=Layer.DEVICES,
                stage=Stage.RECON,
                target=target,
                in_scope=True,
                severity=Severity.INFO,
                title=f"Shodan: {r['product'] or 'unknown service'} on {r['port']}/{r['transport']}",
                description=f"version={r['version']}" if r["version"] else "",
                evidence=f"cpe={r['cpe']}" if r["cpe"] else "shodan host record",
            )
            for r in records
        ]
