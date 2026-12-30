"""
CommixVerifyAdapter — Verify stage, Sites layer. Tier 1.

Kept in its own file, separate from commix_exploit.py — see
sqlmap_verify.py's docstring for why this split is load-bearing, not
just tidiness. Detection-only (`--level=1`, no execution flag) is
safe to automate.
"""

from __future__ import annotations

import re

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity

_INJECTABLE_RE = re.compile(r"the tested parameter.*?injectable", re.IGNORECASE)


def parse_commix_output(stdout: str) -> bool:
    return bool(_INJECTABLE_RE.search(stdout)) or "is injectable" in stdout.lower()


@register_adapter
class CommixVerifyAdapter(BaseAdapter):
    meta = AdapterMeta(
        name="commix_verify",
        layer=Layer.SITES,
        stage=Stage.VERIFY,
        binary="commix",
        free_tier=True,
        description="Confirms command injection exists, no command executed (commix --batch --level=1).",
    )

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        stdout, stderr, code = await self._run_subprocess(
            "commix", "--batch", "--level=1", "-u", target, timeout=300
        )
        if not parse_commix_output(stdout):
            return [
                Finding(
                    engagement_id=engagement_id,
                    source_module="commix_verify",
                    layer=Layer.SITES,
                    stage=Stage.VERIFY,
                    target=target,
                    in_scope=True,
                    severity=Severity.INFO,
                    title="No command injection confirmed at level=1",
                )
            ]
        return [
            Finding(
                engagement_id=engagement_id,
                source_module="commix_verify",
                layer=Layer.SITES,
                stage=Stage.VERIFY,
                target=target,
                in_scope=True,
                severity=Severity.HIGH,
                title="Confirmed command injection",
                description="Confirmed via non-destructive test, no command executed.",
                evidence=f"commix --level=1 against {target}",
            )
        ]
