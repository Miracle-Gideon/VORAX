"""
MetasploitAdapter — Exploit stage, Devices layer. Tier 2.

NEVER imported by the agent process — see core/adapters/agent_safe_imports.py
(doesn't import this) vs full_imports.py (does). That import boundary,
not a runtime flag, is the actual safety mechanism.

This adapter does not choose, configure, or write an exploit. It only
launches an msfconsole resource script that a HUMAN operator has
already authored and reviewed, against a target already authorized at
the Exploit stage by scope_gate.authorize(). The exploit technique
itself lives entirely in Metasploit's own separately maintained
modules — this class is pure orchestration, the same shape as every
other adapter, just gated to Tier 2.
"""

from __future__ import annotations

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity


@register_adapter
class MetasploitAdapter(BaseAdapter):
    meta = AdapterMeta(
        name="metasploit",
        layer=Layer.DEVICES,
        stage=Stage.EXPLOIT,
        binary="msfconsole",
        free_tier=True,
        description=(
            "Launches an operator-authored msfconsole resource script. "
            "Requires options['resource_script'] — a path the human operator "
            "wrote and reviewed beforehand. This adapter never selects, "
            "generates, or configures exploit logic itself."
        ),
    )

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        resource_script = options.get("resource_script")
        if not resource_script:
            raise ValueError(
                "MetasploitAdapter requires options['resource_script'] — "
                "a human-authored .rc file. It will not run without one."
            )

        stdout, stderr, code = await self._run_subprocess(
            "msfconsole", "-q", "-r", resource_script, timeout=900
        )

        return [
            Finding(
                engagement_id=engagement_id,
                source_module="metasploit",
                layer=Layer.DEVICES,
                stage=Stage.EXPLOIT,
                target=target,
                in_scope=True,
                severity=Severity.HIGH,
                title=f"Exploit stage executed via operator script: {resource_script}",
                description="Raw console output is in evidence; human review required before reporting.",
                evidence=stdout[-2000:],  # tail only — keep the record from bloating
                requires_human_signoff_for=[],  # this run IS the signed-off action, nothing further pending
            )
        ]
