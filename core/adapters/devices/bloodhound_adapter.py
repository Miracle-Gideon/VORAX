"""
BloodhoundAdapter — Recon stage, Devices layer. Tier 1.

Runs bloodhound-python (the Linux-friendly Python collector, as
opposed to the .NET SharpHound.exe) to gather AD object data — users,
groups, computers, sessions, ACLs — via LDAP. Same read-only
enumeration category as NetExec's enum mode: it reads what the given
(even low-privilege) domain account can already see.

This adapter deliberately does NOT attempt attack-path analysis
itself — that's BloodHound CE's own graph database job, not something
to reimplement here. It reports collection counts as Findings and
tells the human operator the data is ready to load into BloodHound CE
for the actual graph analysis.

Writes multiple JSON files to a working directory rather than stdout
— same complication as ZAP's file-based report, handled the same way:
the subprocess-plus-file-read step is factored into its own method
(_collect) so it can be mocked directly for an end-to-end test,
separate from the pure parsing function.
"""

from __future__ import annotations

import glob
import json
import os
import shutil
import tempfile

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity


def parse_bloodhound_json_files(json_texts: dict[str, str]) -> dict[str, int]:
    """json_texts: filename -> file content. Returns {object_type: count}
    based on each file's own "meta" block — BloodHound's ingestible JSON
    schema includes {"meta": {"type": "...", "count": N}}."""
    summary: dict[str, int] = {}
    for _name, text in json_texts.items():
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            continue
        meta = data.get("meta", {}) or {}
        obj_type = meta.get("type")
        count = meta.get("count")
        if obj_type and isinstance(count, int):
            summary[obj_type] = summary.get(obj_type, 0) + count
    return summary


@register_adapter
class BloodhoundAdapter(BaseAdapter):
    meta = AdapterMeta(
        name="bloodhound",
        layer=Layer.DEVICES,
        stage=Stage.RECON,
        binary="bloodhound-python",
        free_tier=True,
        description=(
            "AD object collection via LDAP (users/groups/computers/sessions/ACLs). "
            "Requires options['username'], options['password'], options['domain']. "
            "Output is for loading into BloodHound CE — not analyzed here."
        ),
    )

    async def _collect(self, target: str, username: str, password: str, domain: str) -> dict:
        out_dir = tempfile.mkdtemp(prefix="bloodhound_")
        try:
            await self._run_subprocess(
                "bloodhound-python",
                "-u", username, "-p", password, "-d", domain,
                "-ns", target, "-c", "All",
                cwd=out_dir, timeout=600,
            )
            json_texts = {}
            for path in glob.glob(os.path.join(out_dir, "*.json")):
                with open(path, "r", encoding="utf-8") as f:
                    json_texts[os.path.basename(path)] = f.read()
            return json_texts
        finally:
            shutil.rmtree(out_dir, ignore_errors=True)

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        username = options.get("username")
        password = options.get("password")
        domain = options.get("domain")
        if not all([username, password, domain]):
            raise ValueError(
                "BloodhoundAdapter requires options['username'], options['password'], "
                "and options['domain'] — valid (even low-privilege) domain credentials."
            )

        json_texts = await self._collect(target, username, password, domain)
        summary = parse_bloodhound_json_files(json_texts)

        if not summary:
            return [
                Finding(
                    engagement_id=engagement_id,
                    source_module="bloodhound",
                    layer=Layer.DEVICES,
                    stage=Stage.RECON,
                    target=target,
                    in_scope=True,
                    severity=Severity.INFO,
                    title="bloodhound-python produced no parseable collection output",
                )
            ]

        return [
            Finding(
                engagement_id=engagement_id,
                source_module="bloodhound",
                layer=Layer.DEVICES,
                stage=Stage.RECON,
                target=target,
                in_scope=True,
                severity=Severity.INFO,
                title=f"BloodHound collected {count} {obj_type}",
                description="Load the collected data into BloodHound CE for attack-path analysis.",
                evidence=f"bloodhound-python -c All against domain {domain}",
            )
            for obj_type, count in summary.items()
        ]
