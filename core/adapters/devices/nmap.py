"""
NmapAdapter — Detect stage, Devices layer. Tier 1 (agent-callable).

Runs Nmap's service/version detection against a single target and
returns one Finding per open port. This is read-only reconnaissance —
it observes what's already exposed, it doesn't change anything on the
target — which is exactly why it's safe for the AI agent to call
directly rather than needing a human to trigger it.
"""

from __future__ import annotations

import re

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity

_PORT_LINE = re.compile(r"^(\d+)/(tcp|udp)\s+(\S+)\s+(.*)$", re.MULTILINE)


@register_adapter
class NmapAdapter(BaseAdapter):
    meta = AdapterMeta(
        name="nmap",
        layer=Layer.DEVICES,
        stage=Stage.DETECT,
        binary="nmap",
        free_tier=True,
        description="Service/version detection against a single host (-sV, -Pn, --open).",
    )

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        stdout, stderr, code = await self._run_subprocess(
            "nmap", "-sV", "-Pn", "--open", target, timeout=180
        )

        findings: list[Finding] = []
        for port, proto, state_or_service, rest in _PORT_LINE.findall(stdout):
            findings.append(
                Finding(
                    engagement_id=engagement_id,
                    source_module="nmap",
                    layer=Layer.DEVICES,
                    stage=Stage.DETECT,
                    target=target,
                    in_scope=True,  # caller already verified this via scope_gate before calling run()
                    severity=Severity.INFO,
                    title=f"Open port {port}/{proto}: {state_or_service}",
                    description=rest.strip(),
                    evidence=f"nmap -sV detected '{state_or_service}' on {port}/{proto}",
                )
            )

        if not findings:
            findings.append(
                Finding(
                    engagement_id=engagement_id,
                    source_module="nmap",
                    layer=Layer.DEVICES,
                    stage=Stage.DETECT,
                    target=target,
                    in_scope=True,
                    severity=Severity.INFO,
                    title="nmap run completed with no open ports found",
                    description=(stderr or stdout).strip()[:500],
                )
            )
        return findings
