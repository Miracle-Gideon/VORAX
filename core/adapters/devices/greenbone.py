"""
GreenboneAdapter — Detect stage, Devices layer. Tier 1.

Unlike every other adapter in this project, Greenbone/OpenVAS isn't a
one-shot CLI call — it's a STATEFUL scan managed by a running GVM
daemon (gvmd) over GMP (the Greenbone Management Protocol, an
XML-RPC-style protocol over a Unix socket or TLS). A single run()
here performs five separate protocol steps:

  1. create_target — register the host to scan
  2. create_task    — attach a scan config + scanner to that target
  3. start_task     — kick off the scan (runs on gvmd's side)
  4. poll get_task   — wait until gvmd reports the task "Done"
  5. get_report      — fetch the completed report and parse results

This is why Greenbone got its own dedicated pass rather than being
batched with the one-shot adapters: it needs a GVM daemon already
running and reachable (setup.sh's install-check handles that), a
single scan can run far longer than anything else in this project
(hence the explicit max_wait_seconds bound below — nothing here is
allowed to poll forever), and python-gvm's client is synchronous, so
the whole workflow runs inside asyncio.to_thread() rather than native
async I/O, the same pattern as ShodanAdapter's HTTP call.

Honesty note: python-gvm is imported lazily, inside
_execute_gmp_workflow, not at module level — so this file can be
imported (and registered, and its parser tested) without the
dependency installed or a daemon reachable. I can't execute-test an
actual GMP round-trip here (no GVM daemon reachable in this sandbox),
but parse_greenbone_report IS fully unit-tested against a realistic
sample report, same rigor as every other adapter's parser, and
_execute_gmp_workflow is factored out as its own method specifically
so it's the one seam tests mock — identical reasoning to ZAP's
_run_and_parse and BloodHound's _collect.
"""

from __future__ import annotations

import asyncio
import time
from xml.etree import ElementTree as ET

from core.adapters.base import AdapterMeta, BaseAdapter
from core.registry import register_adapter
from core.schemas.finding import Finding, Layer, Stage, Severity

# Well-known, built-in GVM UUIDs shipped with every install — not secrets,
# just the standard "Full and fast" config and default OpenVAS scanner.
FULL_AND_FAST_CONFIG_ID = "daba56c8-73ec-11df-a475-002264764cea"
DEFAULT_SCANNER_ID = "08b69003-5fc2-4037-a479-93b440211c73"

_THREAT_MAP = {
    "Log": Severity.INFO,
    "Low": Severity.LOW,
    "Medium": Severity.MEDIUM,
    "High": Severity.HIGH,
    "Critical": Severity.CRITICAL,
}


def parse_greenbone_report(xml_text: str) -> list[dict]:
    """Extracts one record per <result> from a GMP get_reports response.
    Uses `.//result` (search at any depth) rather than a fixed path,
    since GMP's report nesting has varied across gvmd versions."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    records = []
    for result in root.findall(".//result"):
        nvt = result.find("nvt")
        cve_text = nvt.findtext("cve", default="") if nvt is not None else ""
        records.append(
            {
                "name": result.findtext("name", default=""),
                "host": result.findtext("host", default=""),
                "port": result.findtext("port", default=""),
                "threat": result.findtext("threat", default="Log"),
                "description": result.findtext("description", default=""),
                "cve": cve_text if cve_text and cve_text != "NOCVE" else None,
            }
        )
    return records


@register_adapter
class GreenboneAdapter(BaseAdapter):
    meta = AdapterMeta(
        name="greenbone",
        layer=Layer.DEVICES,
        stage=Stage.DETECT,
        binary=None,  # talks to gvmd over GMP, not a CLI subprocess
        free_tier=True,
        description=(
            "Full vulnerability scan via a running GVM/OpenVAS daemon over GMP. "
            "Stateful multi-step workflow — see module docstring. Requires "
            "options['username'] and options['password'] (GMP credentials, "
            "separate from any target credentials)."
        ),
    )

    def _execute_gmp_workflow(
        self,
        target: str,
        engagement_id: str,
        username: str,
        password: str,
        socket_path: str,
        poll_interval: int,
        max_wait_seconds: int,
        config_id: str,
        scanner_id: str,
    ) -> str:
        """The actual multi-step GMP workflow — synchronous (python-gvm has
        no async client). Run via asyncio.to_thread() from run()."""
        from gvm.connections import UnixSocketConnection
        from gvm.protocols.gmp import Gmp
        from gvm.transforms import EtreeCheckCommandTransform
        from lxml import etree

        connection = UnixSocketConnection(path=socket_path)
        transform = EtreeCheckCommandTransform()
        with Gmp(connection=connection, transform=transform) as gmp:
            gmp.authenticate(username, password)

            target_resp = gmp.create_target(name=f"vorax-{engagement_id}-{target}", hosts=[target])
            target_id = target_resp.get("id")

            task_resp = gmp.create_task(
                name=f"vorax-{engagement_id}-{target}",
                config_id=config_id,
                target_id=target_id,
                scanner_id=scanner_id,
            )
            task_id = task_resp.get("id")
            gmp.start_task(task_id)

            elapsed = 0
            report_id = None
            while True:
                task = gmp.get_task(task_id)
                status = task.findtext(".//status", default="")
                if status == "Done":
                    report_el = task.find(".//report")
                    report_id = report_el.get("id") if report_el is not None else None
                    break
                if status in ("Stopped", "Interrupted"):
                    raise RuntimeError(f"Greenbone task ended with status '{status}'")
                if elapsed >= max_wait_seconds:
                    raise TimeoutError(f"Greenbone scan did not complete within {max_wait_seconds}s")
                time.sleep(poll_interval)
                elapsed += poll_interval

            report = gmp.get_report(report_id)
            return etree.tostring(report).decode("utf-8")

    async def run(self, target: str, engagement_id: str, **options) -> list[Finding]:
        username = options.get("username")
        password = options.get("password")
        if not username or not password:
            raise ValueError(
                "GreenboneAdapter requires options['username'] and options['password'] "
                "— GMP credentials for the GVM daemon (separate from any target credentials)."
            )

        xml_text = await asyncio.to_thread(
            self._execute_gmp_workflow,
            target,
            engagement_id,
            username,
            password,
            options.get("socket_path", "/run/gvmd/gvmd.sock"),
            options.get("poll_interval_seconds", 30),
            options.get("max_wait_seconds", 3600),
            options.get("config_id", FULL_AND_FAST_CONFIG_ID),
            options.get("scanner_id", DEFAULT_SCANNER_ID),
        )
        records = parse_greenbone_report(xml_text)

        if not records:
            return [
                Finding(
                    engagement_id=engagement_id,
                    source_module="greenbone",
                    layer=Layer.DEVICES,
                    stage=Stage.DETECT,
                    target=target,
                    in_scope=True,
                    severity=Severity.INFO,
                    title="Greenbone scan completed with no results",
                )
            ]

        return [
            Finding(
                engagement_id=engagement_id,
                source_module="greenbone",
                layer=Layer.DEVICES,
                stage=Stage.DETECT,
                target=target,
                in_scope=True,
                severity=_THREAT_MAP.get(r["threat"], Severity.INFO),
                title=r["name"] or "Greenbone finding",
                description=r["description"],
                evidence=f"{r['host']}:{r['port']}" if r["port"] else r["host"],
                cve=r["cve"],
            )
            for r in records
        ]
