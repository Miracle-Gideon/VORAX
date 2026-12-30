"""
SqlmapVerifyAdapter — Verify stage, Sites layer. Tier 1.

Deliberately kept in its OWN FILE, separate from sqlmap_exploit.py.
Importing a Python module executes the entire file — if both tiers
lived in one module, importing "just the verify class" would still
silently run the exploit class's @register_adapter decorator too,
defeating the whole agent/human import-boundary mechanism. One file
per tier is what makes "architecturally absent" actually true.

`--level=1 --risk=1` with no `--dump` only CONFIRMS an injection point
exists — non-destructive, no data touched. sqlmap itself owns the
injection methodology; this file doesn't add or choose any technique.
"""

from __future__ import annotations

import re

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity

_PARAM_RE = re.compile(r"Parameter:\s*(\S+)\s*\(([^)]+)\)")


def parse_sqlmap_output(stdout: str) -> dict:
    """Simplified parser: sqlmap's output is human-readable text, not
    structured data, so this looks for its standard confirmation
    phrase and pulls any "Parameter: x (METHOD)" lines it printed."""
    vulnerable = "following injection point" in stdout.lower()
    params = _PARAM_RE.findall(stdout)
    return {"vulnerable": vulnerable, "params": params}


@register_adapter
class SqlmapVerifyAdapter(BaseAdapter):
    meta = AdapterMeta(
        name="sqlmap_verify",
        layer=Layer.SITES,
        stage=Stage.VERIFY,
        binary="sqlmap",
        free_tier=True,
        description="Confirms SQL injection exists, no data touched (sqlmap --batch --level=1 --risk=1).",
    )

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        stdout, stderr, code = await self._run_subprocess(
            "sqlmap", "--batch", "--level=1", "--risk=1", "-u", target, timeout=300
        )
        result = parse_sqlmap_output(stdout)

        if not result["vulnerable"]:
            return [
                Finding(
                    engagement_id=engagement_id,
                    source_module="sqlmap_verify",
                    layer=Layer.SITES,
                    stage=Stage.VERIFY,
                    target=target,
                    in_scope=True,
                    severity=Severity.INFO,
                    title="No SQL injection confirmed at level=1/risk=1",
                )
            ]

        params = result["params"] or [("unknown", "unknown")]
        return [
            Finding(
                engagement_id=engagement_id,
                source_module="sqlmap_verify",
                layer=Layer.SITES,
                stage=Stage.VERIFY,
                target=target,
                in_scope=True,
                severity=Severity.HIGH,
                title=f"Confirmed SQL injection: parameter '{param}' ({method})",
                description="Confirmed via non-destructive boolean/time-based test, no data accessed.",
                evidence=f"sqlmap --level=1 --risk=1 against {target}",
            )
            for param, method in params
        ]
