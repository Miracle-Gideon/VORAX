"""
ZapBaselineAdapter — Detect stage, Sites layer. Tier 1.
ZapFullAdapter — Verify stage, Sites layer. Tier 1.

Baseline is passive-only: it observes traffic, makes no active
requests. Full adds active scan rules — these send crafted requests,
but ZAP's active rules are non-destructive by design, which is why
"full" stays Tier 1/Verify rather than Exploit (consistent with the
earlier design call on this: a scan probing for a weakness is
different from actually using it).

Both write a JSON report to a temp file (-J) rather than streaming to
stdout — that's how zap-baseline.py/zap-full-scan.py work — so
run() reads that file after the subprocess completes, unlike every
other adapter so far, which parses stdout directly.
"""

from __future__ import annotations

import json
import os
import tempfile

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity

_RISK_MAP = {
    "informational": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
}


def parse_zap_report(raw_json: str) -> list[dict]:
    """ZAP's -J report shape: {"site": [{"alerts": [...]}]}"""
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError:
        return []
    alerts = []
    for site in data.get("site", []) or []:
        alerts.extend(site.get("alerts", []) or [])
    return alerts


def _risk_from_riskdesc(riskdesc: str) -> str:
    # riskdesc looks like "High (Medium)" — risk level before the confidence in parens
    return (riskdesc.split("(")[0] or "informational").strip().lower()


def alerts_to_findings(
    alerts: list[dict], target: str, engagement_id: str, source: str, stage: Stage
) -> list[Finding]:
    if not alerts:
        return [
            Finding(
                engagement_id=engagement_id,
                source_module=source,
                layer=Layer.SITES,
                stage=stage,
                target=target,
                in_scope=True,
                severity=Severity.INFO,
                title=f"{source} completed with no alerts",
            )
        ]

    findings = []
    for a in alerts:
        risk = _risk_from_riskdesc(a.get("riskdesc", ""))
        instances = a.get("instances", []) or []
        evidence = instances[0].get("uri", target) if instances else target
        findings.append(
            Finding(
                engagement_id=engagement_id,
                source_module=source,
                layer=Layer.SITES,
                stage=stage,
                target=target,
                in_scope=True,
                severity=_RISK_MAP.get(risk, Severity.INFO),
                title=a.get("name", "ZAP alert"),
                description=a.get("desc", "") or "",
                evidence=evidence,
            )
        )
    return findings


class _ZapBase(BaseAdapter):
    script_name: str  # set by each concrete subclass

    async def _run_and_parse(self, target: str) -> list[dict]:
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            await self._run_subprocess(self.script_name, "-t", target, "-J", path, timeout=600)
            with open(path, "r", encoding="utf-8") as f:
                raw = f.read()
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
        return parse_zap_report(raw)


@register_adapter
class ZapBaselineAdapter(_ZapBase):
    script_name = "zap-baseline.py"
    meta = AdapterMeta(
        name="zap_baseline",
        layer=Layer.SITES,
        stage=Stage.DETECT,
        binary="zap-baseline.py",
        free_tier=True,
        description="ZAP passive-only scan — observes traffic, no active requests.",
    )

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        alerts = await self._run_and_parse(target)
        return alerts_to_findings(alerts, target, engagement_id, "zap_baseline", Stage.DETECT)


@register_adapter
class ZapFullAdapter(_ZapBase):
    script_name = "zap-full-scan.py"
    meta = AdapterMeta(
        name="zap_full",
        layer=Layer.SITES,
        stage=Stage.VERIFY,
        binary="zap-full-scan.py",
        free_tier=True,
        description="ZAP active scan — crafted but non-destructive requests.",
    )

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        alerts = await self._run_and_parse(target)
        return alerts_to_findings(alerts, target, engagement_id, "zap_full", Stage.VERIFY)
