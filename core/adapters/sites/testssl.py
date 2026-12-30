"""
TestsslAdapter — Detect stage, Sites layer. Tier 1 (agent-callable).

Checks TLS/SSL posture — certificate validity, cipher strength,
protocol downgrade exposure (POODLE/FREAK/DROWN/Logjam-class issues).
This is a pure handshake-probing scan: the tool connects and observes
what the server offers, it does not perform an actual downgrade/MITM
attack. That's a fundamentally different, Exploit-stage capability
(Bettercap) and deliberately isn't built here — see the design
discussion on protocol downgrade earlier in this project.
"""

from __future__ import annotations

import json

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity

_SEVERITY_MAP = {
    "OK": Severity.INFO,
    "INFO": Severity.INFO,
    "DEBUG": Severity.INFO,
    "LOW": Severity.LOW,
    "WARN": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
    "CRITICAL": Severity.CRITICAL,
    "FATAL": Severity.CRITICAL,
}


def parse_testssl_json(raw: str) -> list[dict]:
    """testssl.sh --jsonfile - writes a single JSON array to stdout."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    return data if isinstance(data, list) else []


@register_adapter
class TestsslAdapter(BaseAdapter):
    meta = AdapterMeta(
        name="testssl",
        layer=Layer.SITES,
        stage=Stage.DETECT,
        binary="testssl.sh",
        free_tier=True,
        description="TLS/SSL posture — certs, ciphers, protocol downgrade exposure (testssl.sh --jsonfile - --quiet).",
    )

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        stdout, stderr, code = await self._run_subprocess(
            "testssl.sh", "--jsonfile", "-", "--quiet", target, timeout=300
        )
        entries = parse_testssl_json(stdout)

        if not entries:
            return [
                Finding(
                    engagement_id=engagement_id,
                    source_module="testssl",
                    layer=Layer.SITES,
                    stage=Stage.DETECT,
                    target=target,
                    in_scope=True,
                    severity=Severity.INFO,
                    title="testssl.sh produced no parseable results",
                    description=(stderr or "").strip()[:500],
                )
            ]

        findings = []
        for e in entries:
            severity_str = (e.get("severity") or "INFO").upper()
            findings.append(
                Finding(
                    engagement_id=engagement_id,
                    source_module="testssl",
                    layer=Layer.SITES,
                    stage=Stage.DETECT,
                    target=target,
                    in_scope=True,
                    severity=_SEVERITY_MAP.get(severity_str, Severity.INFO),
                    title=e.get("id", "testssl check"),
                    description=e.get("finding", "") or "",
                    evidence=f"{e.get('ip', target)}:{e.get('port', '')}",
                    cve=e.get("cve"),
                )
            )
        return findings
