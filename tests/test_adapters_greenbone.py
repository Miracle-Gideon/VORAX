"""Run with: pytest tests/test_adapters_greenbone.py

Note: _execute_gmp_workflow (the actual multi-step GMP protocol
exchange against a live GVM daemon) is the one seam mocked for the
end-to-end run() tests — same reasoning as ZAP's _run_and_parse and
BloodHound's _collect. parse_greenbone_report is tested directly and
fully, with no daemon involved.
"""
import asyncio

import core.adapters.full_imports  # noqa: F401

from core.registry import get_adapter, Tier
from core.schemas.finding import Stage, Layer
from core.adapters.devices.greenbone import GreenboneAdapter, parse_greenbone_report

SAMPLE_REPORT_XML = """
<get_reports_response>
  <report>
    <report>
      <results>
        <result>
          <name>Weak SSH Key Exchange Algorithms</name>
          <host>203.0.113.55</host>
          <port>22/tcp</port>
          <threat>Medium</threat>
          <description>The remote SSH server supports weak key exchange algorithms.</description>
          <nvt><cve>NOCVE</cve></nvt>
        </result>
        <result>
          <name>Apache HTTP Server Multiple Vulnerabilities</name>
          <host>203.0.113.55</host>
          <port>443/tcp</port>
          <threat>High</threat>
          <description>Multiple vulnerabilities in Apache.</description>
          <nvt><cve>CVE-2023-25690</cve></nvt>
        </result>
      </results>
    </report>
  </report>
</get_reports_response>
"""


def test_greenbone_registered_tier1_detect_no_binary():
    r = get_adapter("greenbone")
    assert r.tier == Tier.EXECUTION
    assert r.meta.stage == Stage.DETECT
    assert r.meta.layer == Layer.DEVICES
    assert r.meta.binary is None  # talks GMP, not a CLI subprocess


def test_parse_greenbone_report():
    records = parse_greenbone_report(SAMPLE_REPORT_XML)
    assert len(records) == 2
    assert records[0]["threat"] == "Medium"
    assert records[0]["cve"] is None  # "NOCVE" correctly treated as no CVE
    assert records[1]["cve"] == "CVE-2023-25690"


def test_parse_greenbone_report_handles_garbage():
    assert parse_greenbone_report("not xml") == []


def test_greenbone_run_requires_credentials():
    import pytest

    adapter = GreenboneAdapter()
    with pytest.raises(ValueError):
        asyncio.run(adapter.run("203.0.113.55", "eng-1"))


def test_greenbone_run_mocked(monkeypatch):
    adapter = GreenboneAdapter()

    def fake_workflow(*a, **k):
        return SAMPLE_REPORT_XML

    monkeypatch.setattr(adapter, "_execute_gmp_workflow", fake_workflow)
    findings = asyncio.run(
        adapter.run("203.0.113.55", "eng-1", username="admin", password="pw")
    )
    assert len(findings) == 2
    assert findings[1].cve == "CVE-2023-25690"
    assert findings[1].severity == "high"


def test_greenbone_run_no_results(monkeypatch):
    adapter = GreenboneAdapter()

    def fake_workflow(*a, **k):
        return "<get_reports_response><report><report><results/></report></report></get_reports_response>"

    monkeypatch.setattr(adapter, "_execute_gmp_workflow", fake_workflow)
    findings = asyncio.run(
        adapter.run("203.0.113.55", "eng-1", username="admin", password="pw")
    )
    assert len(findings) == 1
    assert "no results" in findings[0].title
