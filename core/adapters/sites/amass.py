"""
AmassAdapter — Recon stage, Sites layer. Tier 1 (agent-callable).

Passive subdomain enumeration against a domain. Passive mode only
queries existing public data sources (certificate transparency logs,
public DNS datasets, etc.) rather than actively brute-forcing or
resolving against the target itself — read-only reconnaissance, same
safety category as Nmap's service detection.

IMPORTANT design note: unlike Nmap/Nuclei, this adapter DISCOVERS NEW
targets (subdomains) that were never individually checked against the
scope file — only the original `target` domain was. So findings here
are deliberately marked in_scope=False: an adapter has no access to
ScopeFile by design, so it is not in a position to claim a newly
discovered hostname is authorized. The orchestrator (Phase 4) is
responsible for re-validating each discovered subdomain against
scope_gate.is_in_scope() and flipping this to True only for the ones
that actually match — nothing downstream should act on a discovered
target before that re-check happens.
"""

from __future__ import annotations

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity


def parse_amass_output(stdout: str) -> list[str]:
    """amass enum -passive prints one discovered subdomain per line."""
    subdomains = []
    for line in stdout.splitlines():
        line = line.strip()
        if line and "." in line and " " not in line:
            subdomains.append(line)
    return sorted(set(subdomains))


@register_adapter
class AmassAdapter(BaseAdapter):
    meta = AdapterMeta(
        name="amass",
        layer=Layer.SITES,
        stage=Stage.RECON,
        binary="amass",
        free_tier=True,
        description="Passive subdomain enumeration (amass enum -passive -d <domain>).",
    )

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        stdout, stderr, code = await self._run_subprocess(
            "amass", "enum", "-passive", "-d", target, timeout=180
        )
        subdomains = parse_amass_output(stdout)

        if not subdomains:
            return [
                Finding(
                    engagement_id=engagement_id,
                    source_module="amass",
                    layer=Layer.SITES,
                    stage=Stage.RECON,
                    target=target,
                    in_scope=True,  # reporting on the ORIGINAL target itself here, not a discovery
                    severity=Severity.INFO,
                    title="amass passive enumeration found no subdomains",
                    description=(stderr or stdout).strip()[:500],
                )
            ]

        return [
            Finding(
                engagement_id=engagement_id,
                source_module="amass",
                layer=Layer.SITES,
                stage=Stage.RECON,
                target=sub,
                in_scope=False,  # NEW target — pending orchestrator scope re-validation, see module docstring
                severity=Severity.INFO,
                title=f"Discovered subdomain: {sub}",
                description=f"Found via passive enumeration of {target}; not yet scope-validated",
                evidence=f"amass enum -passive -d {target}",
            )
            for sub in subdomains
        ]
