"""Run with: pytest tests/test_adapters_batch3.py

Note on ZAP tests: unlike other adapters, ZapBaselineAdapter/
ZapFullAdapter write a report to a temp FILE rather than parsing
stdout directly. The natural seam to mock for an end-to-end run() test
is therefore _run_and_parse() (which encapsulates both the subprocess
call and the file read), not _run_subprocess() alone.
"""
import asyncio

import core.adapters.full_imports  # noqa: F401

from core.registry import get_adapter, Tier
from core.schemas.finding import Stage, Layer

from core.adapters.sites.zap import ZapBaselineAdapter, ZapFullAdapter, parse_zap_report
from core.adapters.sites.sqlmap_verify import SqlmapVerifyAdapter, parse_sqlmap_output
from core.adapters.sites.sqlmap_exploit import SqlmapExploitAdapter
from core.adapters.sites.commix_verify import CommixVerifyAdapter, parse_commix_output
from core.adapters.sites.commix_exploit import CommixExploitAdapter

SAMPLE_ZAP_REPORT = """
{
  "site": [
    {"alerts": [
      {"name": "Cross Site Scripting", "riskdesc": "High (Medium)",
       "desc": "Reflected XSS found", "instances": [{"uri": "https://shop.acme.com/search?q=x"}]}
    ]}
  ]
}
"""

SAMPLE_SQLMAP_VULNERABLE = """
sqlmap identified the following injection point(s) with a total of 45 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
---
"""

SAMPLE_SQLMAP_CLEAN = "all tested parameters do not appear to be injectable"

SAMPLE_COMMIX_VULNERABLE = "(+) The tested parameter 'cmd' appears to be injectable"
SAMPLE_COMMIX_CLEAN = "(-) No parameter(s) found for testing"


# ---- registration / tiering ----

def test_zap_baseline_tier1_detect():
    r = get_adapter("zap_baseline")
    assert r.tier == Tier.EXECUTION and r.meta.stage == Stage.DETECT and r.meta.layer == Layer.SITES


def test_zap_full_tier1_verify():
    r = get_adapter("zap_full")
    assert r.tier == Tier.EXECUTION and r.meta.stage == Stage.VERIFY


def test_sqlmap_verify_tier1_sqlmap_exploit_tier2():
    v = get_adapter("sqlmap_verify")
    e = get_adapter("sqlmap_exploit")
    assert v.tier == Tier.EXECUTION and v.meta.stage == Stage.VERIFY
    assert e.tier == Tier.EXPLOIT and e.meta.stage == Stage.EXPLOIT


def test_commix_verify_tier1_commix_exploit_tier2():
    v = get_adapter("commix_verify")
    e = get_adapter("commix_exploit")
    assert v.tier == Tier.EXECUTION and v.meta.stage == Stage.VERIFY
    assert e.tier == Tier.EXPLOIT and e.meta.stage == Stage.EXPLOIT


# ---- pure parsing functions ----

def test_parse_zap_report():
    alerts = parse_zap_report(SAMPLE_ZAP_REPORT)
    assert len(alerts) == 1
    assert alerts[0]["name"] == "Cross Site Scripting"


def test_parse_sqlmap_output_vulnerable():
    result = parse_sqlmap_output(SAMPLE_SQLMAP_VULNERABLE)
    assert result["vulnerable"] is True
    assert result["params"] == [("id", "GET")]


def test_parse_sqlmap_output_clean():
    result = parse_sqlmap_output(SAMPLE_SQLMAP_CLEAN)
    assert result["vulnerable"] is False


def test_parse_commix_output_vulnerable():
    assert parse_commix_output(SAMPLE_COMMIX_VULNERABLE) is True


def test_parse_commix_output_clean():
    assert parse_commix_output(SAMPLE_COMMIX_CLEAN) is False


# ---- end-to-end run(), subprocess/file-read mocked ----

def test_zap_baseline_run_mocked(monkeypatch):
    adapter = ZapBaselineAdapter()

    async def fake_parse(target):
        return parse_zap_report(SAMPLE_ZAP_REPORT)

    monkeypatch.setattr(adapter, "_run_and_parse", fake_parse)
    findings = asyncio.run(adapter.run("shop.acme.com", "eng-1"))
    assert len(findings) == 1
    assert findings[0].severity == "high"


def test_sqlmap_verify_run_mocked(monkeypatch):
    adapter = SqlmapVerifyAdapter()

    async def fake(*a, **k):
        return (SAMPLE_SQLMAP_VULNERABLE, "", 0)

    monkeypatch.setattr(adapter, "_run_subprocess", fake)
    findings = asyncio.run(adapter.run("https://shop.acme.com/?id=1", "eng-1"))
    assert len(findings) == 1
    assert "id" in findings[0].title


def test_sqlmap_exploit_requires_dump_flow_and_flags_for_review(monkeypatch):
    adapter = SqlmapExploitAdapter()

    async def fake(*a, **k):
        return ("dumped table contents...", "", 0)

    monkeypatch.setattr(adapter, "_run_subprocess", fake)
    findings = asyncio.run(adapter.run("https://shop.acme.com/?id=1", "eng-1"))
    assert findings[0].severity == "critical"
    assert findings[0].requires_human_signoff_for == []  # this run IS the signed-off action


def test_commix_exploit_requires_operator_command(monkeypatch):
    import pytest

    adapter = CommixExploitAdapter()
    with pytest.raises(ValueError):
        asyncio.run(adapter.run("https://shop.acme.com/?cmd=x", "eng-1"))
